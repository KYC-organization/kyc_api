"""Validation des documents : lecture bornée, octets magiques, anti-polyglotte et Pillow."""

import hashlib
import io
import struct
import threading
import warnings
from dataclasses import dataclass
from typing import BinaryIO

import pillow_heif
from django.conf import settings
from PIL import Image, UnidentifiedImageError

from apps.verifications.exceptions import VerificationValidationError

# Enregistre l'opener HEIF/HEIC dans Pillow sans activer AVIF ni ré-encoder les octets bruts.
pillow_heif.register_heif_opener()

DocumentSource = bytes | bytearray | memoryview | BinaryIO

_PILLOW_CONFIG_LOCK = threading.Lock()

MAGIC_CONTENT_TYPE_TO_PILLOW_FORMAT: dict[str, str] = {
    "image/jpeg": "JPEG",
    "image/png": "PNG",
    "image/webp": "WEBP",
    "image/heic": "HEIF",
    "image/heif": "HEIF",
}

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_JPEG_SOI = b"\xff\xd8"
_JPEG_STANDALONE_MARKERS = frozenset({0x01, *range(0xD0, 0xD8), 0xD8, 0xD9})
_HEIC_BRANDS = frozenset({b"heic", b"heix", b"hevc", b"hevx"})
_HEIF_BRANDS = frozenset({b"mif1", b"msf1"})
_DISALLOWED_ISOBMFF_BRANDS = frozenset({b"avif", b"avis"})


@dataclass(frozen=True)
class ValidationLimits:
    """Limites de validation chargées à l'exécution depuis les settings Django."""

    max_bytes: int
    allowed_content_types: frozenset[str]
    min_dimension: int
    max_dimension: int
    max_pixels: int


@dataclass(frozen=True)
class ValidatedDocument:
    """Octets bruts validés et métadonnées calculées côté serveur (sans réencodage)."""

    content: bytes
    content_type: str
    size_bytes: int
    sha256: str
    width: int
    height: int


def get_validation_limits() -> ValidationLimits:
    """Charge dynamiquement les limites de validation documentaire depuis Django settings."""
    return ValidationLimits(
        max_bytes=int(getattr(settings, "VERIFICATION_MAX_DOCUMENT_BYTES", 5 * 1024 * 1024)),
        allowed_content_types=frozenset(
            getattr(
                settings,
                "VERIFICATION_ALLOWED_CONTENT_TYPES",
                ("image/jpeg", "image/png", "image/webp", "image/heic", "image/heif"),
            )
        ),
        min_dimension=int(getattr(settings, "VERIFICATION_MIN_IMAGE_DIMENSION", 100)),
        max_dimension=int(getattr(settings, "VERIFICATION_MAX_IMAGE_DIMENSION", 8000)),
        max_pixels=int(getattr(settings, "VERIFICATION_MAX_IMAGE_PIXELS", 25_000_000)),
    )


def _read_bounded_stream(source: BinaryIO, max_bytes: int) -> bytes:
    """Lit au plus max_bytes + 1 octets d'un flux binaire en gérant les lectures partielles."""
    if hasattr(source, "seekable") and source.seekable():
        source.seek(0)
    remaining = max_bytes + 1
    chunks: list[bytes] = []
    while remaining > 0:
        chunk = source.read(remaining)
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise VerificationValidationError(
                "Le document doit être fourni en octets binaires.",
                code="INVALID_DOCUMENT_STREAM",
            )
        if not chunk:
            break
        raw_chunk = bytes(chunk)
        chunks.append(raw_chunk)
        remaining -= len(raw_chunk)
    return b"".join(chunks)


def _read_bounded_bytes(source: DocumentSource, max_bytes: int) -> bytes:
    """Lit au plus max_bytes + 1 octets et rejette les documents vides ou trop volumineux."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source[: max_bytes + 1])
    elif hasattr(source, "read"):
        raw = _read_bounded_stream(source, max_bytes)
    else:
        raise VerificationValidationError(
            "Source de document non prise en charge.",
            code="INVALID_DOCUMENT_STREAM",
        )

    if len(raw) == 0:
        raise VerificationValidationError("Le document est vide.", code="DOCUMENT_EMPTY")
    if len(raw) > max_bytes:
        raise VerificationValidationError(
            "La taille du document dépasse la limite autorisée.",
            code="DOCUMENT_TOO_LARGE",
        )
    return raw


def _parse_isobmff_box_header(raw_bytes: bytes, pos: int) -> tuple[int, bytes, int] | None:
    """Lit l'en-tête d'une boîte ISO BMFF et retourne (box_size, box_type, header_size)."""
    total = len(raw_bytes)
    if pos + 8 > total:
        return None
    box_size = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
    box_type = raw_bytes[pos + 4 : pos + 8]
    if not all(0x20 <= byte <= 0x7E for byte in box_type):
        return None
    if box_size == 1:
        if pos + 16 > total:
            return None
        extended_size = struct.unpack(">Q", raw_bytes[pos + 8 : pos + 16])[0]
        if extended_size < 16:
            return None
        return extended_size, box_type, 16
    # Une taille à 0 (jusqu'à EOF) est refusée pour empêcher les charges polyglottes en queue.
    if box_size < 8:
        return None
    return box_size, box_type, 8


def _detect_heif_magic_content_type(raw_bytes: bytes) -> str | None:
    """Détecte image/heic ou image/heif depuis la boîte ftyp ISO BMFF (sans AVIF)."""
    header = _parse_isobmff_box_header(raw_bytes, 0)
    if header is None:
        return None
    box_size, box_type, header_size = header
    if box_type != b"ftyp" or box_size > len(raw_bytes) or box_size < header_size + 8:
        return None

    major_brand = raw_bytes[header_size : header_size + 4]
    if major_brand in _DISALLOWED_ISOBMFF_BRANDS:
        return None
    if major_brand in _HEIC_BRANDS:
        return "image/heic"
    if major_brand not in _HEIF_BRANDS:
        return None

    # Inspecte les brands compatibles pour écarter un conteneur mif1 réservé à AVIF.
    compat_start = header_size + 8
    compat_brands = {
        raw_bytes[offset : offset + 4]
        for offset in range(compat_start, box_size - 3, 4)
    }
    if compat_brands & _DISALLOWED_ISOBMFF_BRANDS and not (compat_brands & _HEIC_BRANDS):
        return None
    return "image/heif"


def _detect_magic_content_type(raw_bytes: bytes, allowed: frozenset[str]) -> str:
    """Détecte le type MIME uniquement par octets magiques, sans nom de fichier ni en-tête."""
    detected: str | None = None
    if raw_bytes.startswith(b"\xff\xd8\xff"):
        detected = "image/jpeg"
    elif raw_bytes.startswith(_PNG_SIGNATURE):
        detected = "image/png"
    elif len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        detected = "image/webp"
    else:
        detected = _detect_heif_magic_content_type(raw_bytes)

    if detected is None or detected not in allowed:
        raise VerificationValidationError(
            "Format de document non autorisé ou signature invalide.",
            code="UNSUPPORTED_DOCUMENT_TYPE",
        )
    return detected


def _assert_no_trailing_payload_png(raw_bytes: bytes) -> None:
    """Vérifie qu'un PNG se termine par IEND exactement à EOF (rejette les polyglottes)."""
    pos = len(_PNG_SIGNATURE)
    total = len(raw_bytes)
    while pos + 12 <= total:
        length = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
        chunk_type = raw_bytes[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > total:
            raise VerificationValidationError(
                "Structure PNG tronquée ou invalide.",
                code="CORRUPTED_DOCUMENT",
            )
        pos = chunk_end
        if chunk_type == b"IEND":
            if pos != total:
                raise VerificationValidationError(
                    "Contenu inattendu détecté après la fin du fichier PNG.",
                    code="POLYGLOT_DOCUMENT_REJECTED",
                )
            return

    raise VerificationValidationError(
        "Marqueur de fin PNG absent.",
        code="CORRUPTED_DOCUMENT",
    )


def _assert_no_trailing_payload_webp(raw_bytes: bytes) -> None:
    """Vérifie que la taille RIFF WebP correspond exactement à EOF (anti-polyglotte)."""
    riff_size = struct.unpack("<I", raw_bytes[4:8])[0]
    expected_min = 8 + riff_size
    expected_padded = expected_min + (riff_size % 2)
    if len(raw_bytes) not in (expected_min, expected_padded):
        raise VerificationValidationError(
            "Structure WebP invalide ou contenu additionnel détecté.",
            code="POLYGLOT_DOCUMENT_REJECTED",
        )


def _skip_jpeg_segment(raw_bytes: bytes, pos: int) -> int:
    """Avance après un segment JPEG de longueur variable en vérifiant les bornes."""
    total = len(raw_bytes)
    if pos + 2 > total:
        raise VerificationValidationError("Segment JPEG tronqué.", code="CORRUPTED_DOCUMENT")
    seg_len = struct.unpack(">H", raw_bytes[pos : pos + 2])[0]
    if seg_len < 2 or pos + seg_len > total:
        raise VerificationValidationError("Segment JPEG invalide.", code="CORRUPTED_DOCUMENT")
    return pos + seg_len


def _find_jpeg_eoi_end(raw_bytes: bytes) -> int:
    """Parcourt les marqueurs JPEG de SOI à EOI et retourne l'offset juste après EOI."""
    if not raw_bytes.startswith(_JPEG_SOI):
        raise VerificationValidationError("Structure JPEG invalide.", code="CORRUPTED_DOCUMENT")

    pos = 2
    total = len(raw_bytes)
    while pos < total:
        while pos < total and raw_bytes[pos] != 0xFF:
            pos += 1
        while pos < total and raw_bytes[pos] == 0xFF:
            pos += 1
        if pos >= total:
            break
        marker = raw_bytes[pos]
        pos += 1
        if marker == 0xD9:
            return pos
        if marker in _JPEG_STANDALONE_MARKERS:
            continue
        pos = _skip_jpeg_segment(raw_bytes, pos)
        if marker == 0xDA:
            return _scan_jpeg_entropy_to_eoi(raw_bytes, pos)

    raise VerificationValidationError("Marqueur de fin JPEG absent.", code="CORRUPTED_DOCUMENT")


def _scan_jpeg_entropy_to_eoi(raw_bytes: bytes, start_pos: int) -> int:
    """Parcourt les données entropiques JPEG après SOS (byte-stuffing et redémarrages)."""
    pos = start_pos
    total = len(raw_bytes)
    while pos < total - 1:
        if raw_bytes[pos] != 0xFF:
            pos += 1
            continue
        while pos < total - 1 and raw_bytes[pos + 1] == 0xFF:
            pos += 1
        if pos >= total - 1:
            break
        marker = raw_bytes[pos + 1]
        pos += 2
        if marker == 0x00 or 0xD0 <= marker <= 0xD7:
            continue
        if marker == 0xD9:
            return pos
        if marker not in _JPEG_STANDALONE_MARKERS:
            pos = _skip_jpeg_segment(raw_bytes, pos)

    raise VerificationValidationError("Marqueur de fin JPEG absent.", code="CORRUPTED_DOCUMENT")


def _assert_no_trailing_payload_isobmff(raw_bytes: bytes) -> None:
    """Vérifie que les boîtes ISO BMFF (HEIC/HEIF) atteignent exactement EOF sans polyglotte."""
    pos = 0
    total = len(raw_bytes)
    seen_boxes: set[bytes] = set()
    while pos < total:
        header = _parse_isobmff_box_header(raw_bytes, pos)
        if header is None or pos + header[0] > total:
            # Si les boîtes HEIF essentielles ont déjà été lues, il s'agit de données en queue.
            if {b"ftyp", b"meta", b"mdat"}.issubset(seen_boxes):
                raise VerificationValidationError(
                    "Contenu inattendu détecté après la fin du fichier HEIF/HEIC.",
                    code="POLYGLOT_DOCUMENT_REJECTED",
                )
            raise VerificationValidationError(
                "Structure HEIF/HEIC tronquée ou invalide.",
                code="CORRUPTED_DOCUMENT",
            )
        box_size, box_type, _ = header
        seen_boxes.add(box_type)
        pos += box_size

    if not {b"ftyp", b"meta"}.issubset(seen_boxes):
        raise VerificationValidationError(
            "Boîtes ISO BMFF obligatoires absentes du fichier HEIF/HEIC.",
            code="CORRUPTED_DOCUMENT",
        )


def _assert_container_boundaries(raw_bytes: bytes, content_type: str) -> None:
    """Rejette les charges polyglottes ajoutées après la fin valide du conteneur image."""
    if content_type == "image/png":
        _assert_no_trailing_payload_png(raw_bytes)
        return
    if content_type == "image/webp":
        _assert_no_trailing_payload_webp(raw_bytes)
        return
    if content_type == "image/jpeg":
        eoi_end = _find_jpeg_eoi_end(raw_bytes)
        if eoi_end != len(raw_bytes):
            raise VerificationValidationError(
                "Contenu inattendu détecté après la fin du fichier JPEG.",
                code="POLYGLOT_DOCUMENT_REJECTED",
            )
        return
    if content_type in ("image/heic", "image/heif"):
        _assert_no_trailing_payload_isobmff(raw_bytes)


def _check_dimensions(width: int, height: int, limits: ValidationLimits) -> None:
    """Applique les dimensions min/max configurées et le plafond total de pixels."""
    if (
        width < limits.min_dimension
        or height < limits.min_dimension
        or width > limits.max_dimension
        or height > limits.max_dimension
    ):
        raise VerificationValidationError(
            "Les dimensions de l'image ne respectent pas les limites autorisées.",
            code="IMAGE_DIMENSIONS_INVALID",
        )
    if width * height > limits.max_pixels:
        raise VerificationValidationError(
            "La résolution totale de l'image dépasse le seuil de sécurité.",
            code="IMAGE_PIXEL_LIMIT_EXCEEDED",
        )


def _verify_image_structure(raw_bytes: bytes, expected_format: str) -> None:
    """Première passe Pillow : vérifie le format du conteneur et l'intégrité via verify()."""
    with Image.open(io.BytesIO(raw_bytes)) as img:
        if img.format != expected_format:
            raise VerificationValidationError(
                "Le contenu ne correspond pas à la signature détectée.",
                code="UNSUPPORTED_DOCUMENT_TYPE",
            )
        img.verify()


def _reopen_and_decode_image(
    raw_bytes: bytes,
    *,
    expected_format: str,
    limits: ValidationLimits,
) -> tuple[int, int]:
    """Deuxième passe Pillow : rouvre un flux neuf, vérifie la taille et décode les pixels."""
    with Image.open(io.BytesIO(raw_bytes)) as reopened:
        if reopened.format != expected_format:
            raise VerificationValidationError(
                "Le contenu ne correspond pas à la signature détectée.",
                code="UNSUPPORTED_DOCUMENT_TYPE",
            )
        width, height = reopened.size
        _check_dimensions(width, height, limits)
        reopened.load()
        return width, height


def _verify_and_decode_with_pillow(
    raw_bytes: bytes,
    *,
    expected_format: str,
    limits: ValidationLimits,
) -> tuple[int, int]:
    """Exécute verify() de Pillow, puis rouvre pour contrôler les dimensions et décoder."""
    # Verrou autour de Image.MAX_IMAGE_PIXELS et des warnings pour isoler la concurrence.
    with _PILLOW_CONFIG_LOCK:
        previous_max_pixels = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = limits.max_pixels
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                _verify_image_structure(raw_bytes, expected_format)
                return _reopen_and_decode_image(
                    raw_bytes,
                    expected_format=expected_format,
                    limits=limits,
                )
        except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
            raise VerificationValidationError(
                "L'image dépasse la limite de pixels autorisée.",
                code="IMAGE_PIXEL_LIMIT_EXCEEDED",
            ) from exc
        except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
            raise VerificationValidationError(
                "Le document image est corrompu ou illisible.",
                code="CORRUPTED_DOCUMENT",
            ) from exc
        finally:
            Image.MAX_IMAGE_PIXELS = previous_max_pixels


def validate_document_input(source: DocumentSource) -> ValidatedDocument:
    """Valide les octets bruts sans réencodage afin que les octets stockés égalent sha256."""
    limits = get_validation_limits()
    raw_bytes = _read_bounded_bytes(source, limits.max_bytes)
    content_type = _detect_magic_content_type(raw_bytes, limits.allowed_content_types)
    _assert_container_boundaries(raw_bytes, content_type)
    expected_format = MAGIC_CONTENT_TYPE_TO_PILLOW_FORMAT[content_type]
    width, height = _verify_and_decode_with_pillow(
        raw_bytes,
        expected_format=expected_format,
        limits=limits,
    )
    return ValidatedDocument(
        content=raw_bytes,
        content_type=content_type,
        size_bytes=len(raw_bytes),
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        width=width,
        height=height,
    )
