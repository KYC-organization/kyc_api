"""Chiffrement Fernet versionné dédié au stockage temporaire de declared_data."""

import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings

from apps.verifications.exceptions import VerificationError


class VerificationCryptoError(VerificationError):
    """Erreur interne de chiffrement/déchiffrement de declared_data (sans fuite de secret)."""

    def __init__(
        self,
        message: str = "Erreur interne de chiffrement des données déclarées.",
        *,
        code: str = "DECLARED_DATA_CRYPTO_ERROR",
    ) -> None:
        super().__init__(message, code=code, http_status=500)


def _get_encryption_keys() -> dict[int, str]:
    """Charge le dictionnaire versionné des clés Fernet configurées."""
    raw_keys = getattr(settings, "VERIFICATION_DATA_ENCRYPTION_KEYS", None)
    if not isinstance(raw_keys, dict) or not raw_keys:
        raise VerificationCryptoError(
            "Aucune clé de chiffrement n'est configurée pour les données déclarées."
        )
    keys: dict[int, str] = {}
    for raw_version, value in raw_keys.items():
        try:
            version = int(raw_version)
        except (TypeError, ValueError) as exc:
            raise VerificationCryptoError(
                "Version de clé de chiffrement invalide dans la configuration."
            ) from exc
        if version < 1 or not isinstance(value, str) or not value.strip():
            raise VerificationCryptoError("Configuration de clé Fernet invalide.")
        keys[version] = value
    return keys


def _build_fernet_for_version(version: int) -> Fernet:
    """Instancie le chiffreur Fernet correspondant à une version de clé précise."""
    keys = _get_encryption_keys()
    raw_key = keys.get(version)
    if not raw_key:
        raise VerificationCryptoError(
            f"Version de clé de chiffrement introuvable (version={version})."
        )
    try:
        return Fernet(raw_key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise VerificationCryptoError("Clé Fernet invalide pour les données déclarées.") from exc


def get_active_key_version() -> int:
    """Retourne la version de clé active utilisée pour tout nouveau chiffrement."""
    raw_version = getattr(settings, "VERIFICATION_DATA_ACTIVE_KEY_VERSION", 1)
    try:
        version = int(raw_version)
    except (TypeError, ValueError) as exc:
        raise VerificationCryptoError("VERIFICATION_DATA_ACTIVE_KEY_VERSION invalide.") from exc
    if version < 1:
        raise VerificationCryptoError("VERIFICATION_DATA_ACTIVE_KEY_VERSION doit être >= 1.")
    return version


def encrypt_declared_data(declared_data: dict[str, str]) -> tuple[str, int]:
    """Chiffre declared_data en JSON canonique avec la clé Fernet active versionnée.

    Retourne le couple (texte_chiffré_ascii, version_de_clé). Ne laisse jamais
    transparaître le texte en clair ni la clé dans une exception.
    """
    version = get_active_key_version()
    fernet = _build_fernet_for_version(version)
    serialized = json.dumps(
        declared_data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    token = fernet.encrypt(serialized).decode("ascii")
    return token, version


def decrypt_declared_data(ciphertext: str, key_version: int) -> dict[str, str]:
    """Déchiffre declared_data en mémoire à partir de sa version de clé (support rotation)."""
    if not ciphertext or not isinstance(ciphertext, str):
        raise VerificationCryptoError("Données déclarées chiffrées absentes ou invalides.")
    if not isinstance(key_version, int) or key_version < 1:
        raise VerificationCryptoError("Version de clé de déchiffrement absente ou invalide.")

    fernet = _build_fernet_for_version(key_version)
    try:
        raw_bytes = fernet.decrypt(ciphertext.encode("ascii"))
    except (InvalidToken, UnicodeEncodeError, ValueError) as exc:
        raise VerificationCryptoError(
            "Impossible de déchiffrer les données déclarées."
        ) from exc

    try:
        parsed: Any = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerificationCryptoError(
            "Format interne des données déclarées déchiffrées invalide."
        ) from exc

    if not isinstance(parsed, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
    ):
        raise VerificationCryptoError(
            "Structure interne des données déclarées déchiffrées invalide."
        )
    return parsed
