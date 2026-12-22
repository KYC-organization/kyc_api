"""Service de stockage privé de documents avec chemins serveur et écritures atomiques."""

import os
import re
import tempfile
import uuid
from pathlib import Path

from django.conf import settings

from apps.api_keys.models import APIKeyEnvironment
from apps.verifications.exceptions import PrivateStorageError

MIME_TO_EXTENSION: dict[str, str] = {
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "image/heic": "heic",
    "image/heif": "heif",
}

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_DIR_MODE = 0o700
_FILE_MODE = 0o600


def _resolve_optional_public_dir(setting_name: str) -> Path | None:
    """Résout un paramètre de répertoire public Django s'il est configuré et non vide."""
    raw_value = getattr(settings, setting_name, None)
    if not raw_value:
        return None
    return Path(raw_value).resolve(strict=False)


def get_private_storage_root() -> Path:
    """Retourne PRIVATE_STORAGE_ROOT résolu après contrôle hors répertoires publics."""
    raw_root = getattr(settings, "PRIVATE_STORAGE_ROOT", None)
    if not raw_root:
        raise PrivateStorageError(
            "PRIVATE_STORAGE_ROOT n'est pas configuré.",
            code="STORAGE_CONFIGURATION_ERROR",
        )

    root = Path(raw_root).resolve(strict=False)
    for public_setting in ("STATIC_ROOT", "MEDIA_ROOT"):
        public_dir = _resolve_optional_public_dir(public_setting)
        if public_dir is None:
            continue
        if root == public_dir or root.is_relative_to(public_dir) or public_dir.is_relative_to(root):
            raise PrivateStorageError(
                "Le stockage privé ne doit jamais recouper un répertoire statique ou média.",
                code="STORAGE_CONFIGURATION_ERROR",
            )
    return root


def build_document_storage_key(
    *,
    company_id: uuid.UUID,
    environment: str,
    verification_id: uuid.UUID,
    document_id: uuid.UUID,
    content_type: str,
) -> str:
    """Construit une clé relative contrôlée par le serveur sans aucune entrée client."""
    if not isinstance(company_id, uuid.UUID):
        raise PrivateStorageError("Identifiant entreprise invalide.", code="INVALID_STORAGE_PATH")
    if not isinstance(verification_id, uuid.UUID):
        raise PrivateStorageError("Identifiant vérification invalide.", code="INVALID_STORAGE_PATH")
    if not isinstance(document_id, uuid.UUID):
        raise PrivateStorageError("Identifiant document invalide.", code="INVALID_STORAGE_PATH")
    if environment not in APIKeyEnvironment.values:
        raise PrivateStorageError("Environnement invalide.", code="INVALID_STORAGE_PATH")

    extension = MIME_TO_EXTENSION.get(content_type)
    if extension is None:
        raise PrivateStorageError("Type MIME non pris en charge.", code="INVALID_STORAGE_PATH")

    return f"{company_id}/{environment}/{verification_id}/{document_id}.{extension}"


def resolve_private_storage_path(storage_key: str) -> Path:
    """Valide une clé de stockage relative et la résout dans PRIVATE_STORAGE_ROOT."""
    if not isinstance(storage_key, str) or not storage_key or "\x00" in storage_key:
        raise PrivateStorageError("Clé de stockage invalide.", code="INVALID_STORAGE_PATH")
    if storage_key.startswith(("/", "\\")) or "\\" in storage_key or ":" in storage_key:
        raise PrivateStorageError("Clé de stockage invalide.", code="INVALID_STORAGE_PATH")

    parts = storage_key.split("/")
    if any(part in ("", ".", "..") or not _SAFE_SEGMENT_RE.fullmatch(part) for part in parts):
        raise PrivateStorageError("Tentative de traversée rejetée.", code="INVALID_STORAGE_PATH")

    root = get_private_storage_root()
    target = (root / Path(*parts)).resolve(strict=False)
    if target == root or not target.is_relative_to(root):
        raise PrivateStorageError("Chemin hors du stockage privé.", code="INVALID_STORAGE_PATH")
    return target


def _ensure_private_directory_chain(root: Path, directory: Path) -> None:
    """Crée les répertoires manquants sous root avec des permissions restrictives 0o700."""
    root.mkdir(parents=True, exist_ok=True)
    relative_parts = directory.relative_to(root).parts
    current = root
    for part in relative_parts:
        current = current / part
        current.mkdir(mode=_DIR_MODE, exist_ok=True)
        try:
            os.chmod(current, _DIR_MODE)
        except OSError:
            pass


def write_private_document(storage_key: str, content: bytes) -> Path:
    """Écrit atomiquement un document privé via fichier temporaire, fsync et os.replace."""
    root = get_private_storage_root()
    target = resolve_private_storage_path(storage_key)
    _ensure_private_directory_chain(root, target.parent)

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".tmp_",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        os.chmod(tmp_path, _FILE_MODE)
        os.replace(tmp_path, target)
        tmp_path = None
        return target
    except OSError as exc:
        raise PrivateStorageError(
            "Impossible d'écrire le document dans le stockage privé.",
            code="STORAGE_IO_ERROR",
        ) from exc
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def read_private_document(storage_key: str) -> bytes:
    """Lit les octets d'un document uniquement via une clé validée dans PRIVATE_STORAGE_ROOT."""
    target = resolve_private_storage_path(storage_key)
    if target.is_symlink() or not target.is_file():
        raise PrivateStorageError(
            "Document introuvable.",
            code="DOCUMENT_NOT_FOUND",
            http_status=404,
        )
    try:
        return target.read_bytes()
    except OSError as exc:
        raise PrivateStorageError(
            "Impossible de lire le document privé.",
            code="STORAGE_IO_ERROR",
        ) from exc


def delete_private_document(storage_key: str) -> bool:
    """Supprime un document privé de manière sûre (nettoyage d'orphelin et future purge)."""
    target = resolve_private_storage_path(storage_key)
    if not target.exists():
        return False
    try:
        target.unlink(missing_ok=True)
        return True
    except OSError as exc:
        raise PrivateStorageError(
            "Impossible de supprimer le document privé.",
            code="STORAGE_IO_ERROR",
        ) from exc
