"""Chiffrement Fernet versionné dédié aux secrets de signature HMAC des webhooks."""

import secrets

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings

from apps.webhooks.exceptions import WebhookCryptoError

WEBHOOK_SECRET_PREFIX = "whsec_"
WEBHOOK_SECRET_ENTROPY_BYTES = 32
WEBHOOK_DISPLAY_PREFIX_LENGTH = 14


def generate_webhook_signing_secret() -> tuple[str, str]:
    """Génère un secret HMAC robuste (affiché une seule fois) et son préfixe d'affichage."""
    raw_secret = f"{WEBHOOK_SECRET_PREFIX}{secrets.token_urlsafe(WEBHOOK_SECRET_ENTROPY_BYTES)}"
    return raw_secret, raw_secret[:WEBHOOK_DISPLAY_PREFIX_LENGTH]


def _get_webhook_encryption_keys() -> dict[int, str]:
    """Charge et valide le dictionnaire versionné des clés Fernet webhook configurées."""
    raw_keys = getattr(settings, "WEBHOOK_SECRET_ENCRYPTION_KEYS", None)
    if not isinstance(raw_keys, dict) or not raw_keys:
        raise WebhookCryptoError(
            "Aucune clé de chiffrement n'est configurée pour les secrets webhook."
        )
    keys: dict[int, str] = {}
    for raw_version, value in raw_keys.items():
        try:
            version = int(raw_version)
        except (TypeError, ValueError) as exc:
            raise WebhookCryptoError(
                "Version de clé de chiffrement webhook invalide dans la configuration."
            ) from exc
        if version < 1 or not isinstance(value, str) or not value.strip():
            raise WebhookCryptoError("Configuration de clé Fernet webhook invalide.")
        keys[version] = value
    return keys


def _build_fernet_for_version(version: int) -> Fernet:
    """Instancie le chiffreur Fernet correspondant à la version demandée."""
    keys = _get_webhook_encryption_keys()
    raw_key = keys.get(version)
    if not raw_key:
        raise WebhookCryptoError(
            f"Version de clé de chiffrement webhook introuvable (version={version})."
        )
    try:
        return Fernet(raw_key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise WebhookCryptoError("Clé Fernet invalide pour les secrets webhook.") from exc


def get_active_webhook_key_version() -> int:
    """Retourne la version de clé Fernet active pour le chiffrement des nouveaux secrets."""
    raw_version = getattr(settings, "WEBHOOK_SECRET_ACTIVE_KEY_VERSION", 1)
    try:
        version = int(raw_version)
    except (TypeError, ValueError) as exc:
        raise WebhookCryptoError("WEBHOOK_SECRET_ACTIVE_KEY_VERSION invalide.") from exc
    if version < 1:
        raise WebhookCryptoError("WEBHOOK_SECRET_ACTIVE_KEY_VERSION doit être >= 1.")
    return version


def encrypt_webhook_secret(raw_secret: str) -> tuple[str, int]:
    """Chiffre un secret HMAC webhook avec la clé Fernet active et retourne (token, version)."""
    if not isinstance(raw_secret, str) or not raw_secret.startswith(WEBHOOK_SECRET_PREFIX):
        raise WebhookCryptoError("Format de secret webhook invalide avant chiffrement.")
    version = get_active_webhook_key_version()
    fernet = _build_fernet_for_version(version)
    token = fernet.encrypt(raw_secret.encode("utf-8")).decode("ascii")
    return token, version


def decrypt_webhook_secret(ciphertext: str, key_version: int) -> str:
    """Déchiffre un secret HMAC webhook en mémoire sans jamais le propager dans les erreurs."""
    if not ciphertext or not isinstance(ciphertext, str):
        raise WebhookCryptoError("Secret webhook chiffré absent ou invalide.")
    if not isinstance(key_version, int) or key_version < 1:
        raise WebhookCryptoError("Version de clé de déchiffrement webhook invalide.")

    fernet = _build_fernet_for_version(key_version)
    try:
        plaintext = fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeEncodeError, UnicodeDecodeError, ValueError) as exc:
        raise WebhookCryptoError("Impossible de déchiffrer le secret webhook.") from exc

    if not plaintext.startswith(WEBHOOK_SECRET_PREFIX):
        raise WebhookCryptoError("Secret webhook déchiffré corrompu.")
    return plaintext
