"""Parseur multipart et gestionnaire d'upload en mémoire bornés (rejet 413 sans disque)."""

import io
from typing import Any

from django.conf import settings
from django.core.files.uploadedfile import InMemoryUploadedFile
from django.core.files.uploadhandler import FileUploadHandler
from django.http.multipartparser import (
    MultiPartParser as DjangoMultiPartParser,
)
from django.http.multipartparser import (
    MultiPartParserError,
)
from rest_framework.exceptions import ParseError
from rest_framework.parsers import DataAndFiles, MultiPartParser

from apps.verifications.exceptions import (
    VerificationPayloadTooLargeError,
    VerificationValidationError,
)

_DEFAULT_MAX_REQUEST_BYTES = 11 * 1024 * 1024
_DEFAULT_MAX_DOCUMENT_BYTES = 5 * 1024 * 1024
_DEFAULT_MAX_FILES_PER_REQUEST = 2
_ALLOWED_FILE_FIELDS: frozenset[str] = frozenset({"front", "back"})
_CHUNK_READ_SIZE = 64 * 1024


class _BoundedRequestStream:
    """Enveloppe de flux binaire interrompant la lecture dès dépassement de max_bytes."""

    def __init__(self, stream: Any, *, max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self._bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        """Lit au maximum jusqu'à max_bytes + 1 octets puis lève 413 en cas de dépassement."""
        remaining_plus_one = (self._max_bytes - self._bytes_read) + 1
        if remaining_plus_one <= 0:
            raise VerificationPayloadTooLargeError()

        if size is None or size < 0:
            to_read = remaining_plus_one
        else:
            to_read = min(size, remaining_plus_one)

        chunk = self._stream.read(to_read)
        self._bytes_read += len(chunk)
        if self._bytes_read > self._max_bytes:
            raise VerificationPayloadTooLargeError()
        return chunk


class BoundedMemoryUploadHandler(FileUploadHandler):
    """Gestionnaire d'upload strictement en RAM : aucune écriture temporaire sur disque."""

    chunk_size = _CHUNK_READ_SIZE

    def __init__(
        self,
        *,
        max_files: int,
        max_file_bytes: int,
        max_total_bytes: int,
        allowed_file_fields: frozenset[str] = _ALLOWED_FILE_FIELDS,
    ) -> None:
        super().__init__()
        self._max_files = max_files
        self._max_file_bytes = max_file_bytes
        self._max_total_bytes = max_total_bytes
        self._allowed_file_fields = allowed_file_fields
        self._file_count = 0
        self._total_bytes = 0
        self._current_buffer: io.BytesIO | None = None
        self._current_size = 0
        self._current_field_name: str | None = None
        self._current_content_type: str | None = None
        self._current_charset: str | None = None
        self._current_content_type_extra: dict[str, str] | None = None

    def new_file(
        self,
        field_name: str,
        file_name: str,
        content_type: str,
        content_length: int | None,
        charset: str | None = None,
        content_type_extra: dict[str, str] | None = None,
    ) -> None:
        """Initialise un tampon mémoire et rejette immédiatement les champs ou fichiers en trop."""
        # Tout fichier hors front/back (ex. selfie, face, photo) est rejeté immédiatement.
        if field_name not in self._allowed_file_fields:
            raise VerificationValidationError(
                "Des champs non autorisés ont été fournis dans la requête.",
                code="UNKNOWN_FIELDS",
                http_status=400,
            )

        self._file_count += 1
        if self._file_count > self._max_files:
            raise VerificationValidationError(
                "Le nombre maximal de fichiers par requête est dépassé.",
                code="TOO_MANY_FILES",
                http_status=400,
            )
        if content_length is not None and content_length > self._max_file_bytes:
            raise VerificationPayloadTooLargeError()

        self._current_buffer = io.BytesIO()
        self._current_size = 0
        self._current_field_name = field_name
        self._current_content_type = content_type
        self._current_charset = charset
        self._current_content_type_extra = content_type_extra

    def receive_data_chunk(self, raw_data: bytes, start: int) -> None:
        """Stocke chaque bloc en mémoire et lève 413 dès qu'une borne est dépassée."""
        chunk_len = len(raw_data)
        self._current_size += chunk_len
        self._total_bytes += chunk_len
        if self._current_size > self._max_file_bytes or self._total_bytes > self._max_total_bytes:
            self._current_buffer = None
            raise VerificationPayloadTooLargeError()

        if self._current_buffer is not None:
            self._current_buffer.write(raw_data)
        return None

    def file_complete(self, file_size: int) -> InMemoryUploadedFile | None:
        """Retourne le fichier en mémoire sans jamais conserver le nom client."""
        if self._current_buffer is None:
            return None
        buffer = self._current_buffer
        self._current_buffer = None
        buffer.seek(0)
        return InMemoryUploadedFile(
            file=buffer,
            field_name=self._current_field_name,
            name="document",
            content_type=self._current_content_type or "application/octet-stream",
            size=self._current_size,
            charset=self._current_charset,
            content_type_extra=self._current_content_type_extra,
        )


def _get_upload_limits() -> tuple[int, int, int]:
    """Lit dynamiquement les bornes de requête, fichier et cardinalité depuis settings."""
    max_request_bytes = int(
        getattr(settings, "VERIFICATION_MAX_REQUEST_BYTES", _DEFAULT_MAX_REQUEST_BYTES)
    )
    max_document_bytes = int(
        getattr(settings, "VERIFICATION_MAX_DOCUMENT_BYTES", _DEFAULT_MAX_DOCUMENT_BYTES)
    )
    max_files = int(
        getattr(settings, "VERIFICATION_MAX_FILES_PER_REQUEST", _DEFAULT_MAX_FILES_PER_REQUEST)
    )
    return max_request_bytes, max_document_bytes, max_files


def _read_bounded_chunked_body(stream: Any, max_bytes: int) -> bytes:
    """Lit un flux sans Content-Length en s'arrêtant dès max_bytes + 1 octets."""
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining_plus_one = (max_bytes - total) + 1
        chunk = stream.read(min(_CHUNK_READ_SIZE, remaining_plus_one))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise VerificationPayloadTooLargeError()
        chunks.append(chunk)
    return b"".join(chunks)


def _prepare_bounded_stream(
    meta: dict[str, Any],
    stream: Any,
    *,
    max_request_bytes: int,
) -> Any:
    """Contrôle Content-Length avant lecture puis borne la lecture du flux entrant."""
    raw_content_length = meta.get("CONTENT_LENGTH")
    if raw_content_length not in (None, ""):
        try:
            content_length = int(raw_content_length)
        except (TypeError, ValueError) as exc:
            raise ParseError("En-tête Content-Length invalide.") from exc
        if content_length < 0:
            raise ParseError("En-tête Content-Length invalide.")
        if content_length > max_request_bytes:
            raise VerificationPayloadTooLargeError()
        return _BoundedRequestStream(stream, max_bytes=max_request_bytes)

    # Absence de Content-Length (ex. transfert chunked) : lecture strictement bornée.
    raw_body = _read_bounded_chunked_body(stream, max_request_bytes)
    meta["CONTENT_LENGTH"] = str(len(raw_body))
    return _BoundedRequestStream(io.BytesIO(raw_body), max_bytes=max_request_bytes)


def prepare_chunked_request_if_needed(request: Any) -> None:
    """Borne la lecture d'une requête sans Content-Length avant le parsing DRF.

    DRF ignore le flux quand CONTENT_LENGTH est absent ; cette fonction lit alors le
    flux entrant par blocs jusqu'à max_request_bytes + 1 octets, rejette en 413 dès
    dépassement sans écriture disque, ou réinjecte le tampon borné pour le parseur.
    """
    django_request = request._request
    raw_content_length = django_request.META.get("CONTENT_LENGTH")
    if raw_content_length not in (None, ""):
        return

    max_request_bytes, _, _ = _get_upload_limits()
    raw_body = _read_bounded_chunked_body(django_request._stream, max_request_bytes)
    if not raw_body:
        return

    django_request._stream = io.BytesIO(raw_body)
    django_request._read_started = False
    django_request.META["CONTENT_LENGTH"] = str(len(raw_body))


class BoundedMultiPartParser(MultiPartParser):
    """Parseur DRF multipart borné en taille et en nombre de fichiers, sans écriture disque."""

    def parse(
        self,
        stream: Any,
        media_type: str | None = None,
        parser_context: dict[str, Any] | None = None,
    ) -> DataAndFiles:
        """Analyse un corps multipart en appliquant les bornes avant et pendant la lecture."""
        context = parser_context or {}
        request = context["request"]
        encoding = context.get("encoding", settings.DEFAULT_CHARSET)
        max_request_bytes, max_document_bytes, max_files = _get_upload_limits()

        meta = request.META.copy()
        meta["CONTENT_TYPE"] = media_type
        bounded_stream = _prepare_bounded_stream(
            meta,
            stream,
            max_request_bytes=max_request_bytes,
        )
        upload_handler = BoundedMemoryUploadHandler(
            max_files=max_files,
            max_file_bytes=max_document_bytes,
            max_total_bytes=max_request_bytes,
        )

        try:
            parser = DjangoMultiPartParser(meta, bounded_stream, [upload_handler], encoding)
            data, files = parser.parse()
            return DataAndFiles(data, files)
        except MultiPartParserError as exc:
            raise ParseError("Corps multipart invalide.") from exc
