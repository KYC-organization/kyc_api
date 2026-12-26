"""Fonctions de validation des paramètres Django spécifiques à l'environnement."""

import base64
from typing import Any

from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured

INSECURE_SECRET_PREFIXES = ("CHANGE_ME", "dev-only", "test-only")
INSECURE_BYTES_PREFIXES = (b"CHANGE_ME", b"dev-only", b"test-only")
MIN_SECRET_KEY_LENGTH = 32


def _is_weak_secret(value: str) -> bool:
    """Retourne True si un secret est vide, trop court ou utilise un préfixe factice."""
    return (
        not value
        or len(value) < MIN_SECRET_KEY_LENGTH
        or value.startswith(INSECURE_SECRET_PREFIXES)
    )


def _validate_fernet_key(
    fernet_key: str,
    *,
    setting_name: str = "MFA_ENCRYPTION_KEY",
) -> None:
    """Valide qu'une variable contient une vraie clé Fernet 32 octets non factice."""
    if not fernet_key or fernet_key.startswith(INSECURE_SECRET_PREFIXES):
        raise ImproperlyConfigured(f"{setting_name} must be set to a valid Fernet key.")

    try:
        key_bytes = fernet_key.encode("utf-8")
        Fernet(key_bytes)
        decoded = base64.urlsafe_b64decode(key_bytes)
    except (ValueError, TypeError) as exc:
        raise ImproperlyConfigured(
            f"{setting_name} must be a valid 32-byte urlsafe base64 Fernet key."
        ) from exc

    if decoded.startswith(INSECURE_BYTES_PREFIXES):
        raise ImproperlyConfigured(
            f"{setting_name} must not use a dev/test placeholder key in production."
        )


def _parse_versioned_string_mapping(
    raw_mapping: Any,
    *,
    setting_name: str,
) -> dict[int, str]:
    """Analyse un mapping JSON {version_entier: secret_non_vide} de façon stricte."""
    if not isinstance(raw_mapping, dict):
        raise ImproperlyConfigured(
            f"{setting_name} must be a JSON object mapping version -> key."
        )

    parsed: dict[int, str] = {}
    for raw_version, value in raw_mapping.items():
        try:
            version = int(raw_version)
        except (TypeError, ValueError) as exc:
            raise ImproperlyConfigured(
                f"{setting_name} key {raw_version!r} must be a positive integer."
            ) from exc

        if version < 1:
            raise ImproperlyConfigured(f"{setting_name} version keys must be >= 1.")
        if not isinstance(value, str) or not value.strip():
            raise ImproperlyConfigured(
                f"{setting_name}[{version}] must be a non-empty string."
            )
        parsed[version] = value

    return parsed


def parse_api_key_peppers(raw_peppers: Any) -> dict[int, str]:
    """Analyse le mapping JSON API_KEY_PEPPERS en dictionnaire indexé par entier."""
    return _parse_versioned_string_mapping(raw_peppers, setting_name="API_KEY_PEPPERS")


def parse_verification_data_encryption_keys(raw_keys: Any) -> dict[int, str]:
    """Analyse le mapping JSON VERIFICATION_DATA_ENCRYPTION_KEYS en dictionnaire versionné."""
    return _parse_versioned_string_mapping(
        raw_keys,
        setting_name="VERIFICATION_DATA_ENCRYPTION_KEYS",
    )


def parse_webhook_secret_encryption_keys(raw_keys: Any) -> dict[int, str]:
    """Analyse le mapping JSON WEBHOOK_SECRET_ENCRYPTION_KEYS en dictionnaire versionné."""
    return _parse_versioned_string_mapping(
        raw_keys,
        setting_name="WEBHOOK_SECRET_ENCRYPTION_KEYS",
    )


def validate_positive_int_setting(value: Any, *, setting_name: str) -> int:
    """Valide qu'un paramètre entier de configuration est strictement >= 1."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ImproperlyConfigured(
            f"{setting_name} must be an integer greater than or equal to 1."
        )
    return value


def validate_production_settings(secret_key: str, allowed_hosts: list[str]) -> None:
    """Échoue rapidement si les réglages sécurité de production manquent ou sont faibles."""
    if _is_weak_secret(secret_key):
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY must be set to a strong secret (>= 32 chars) in production."
        )

    if not allowed_hosts:
        raise ImproperlyConfigured(
            "DJANGO_ALLOWED_HOSTS must define at least one host in production."
        )


def validate_production_crypto_settings(
    mfa_encryption_key: str,
    api_key_peppers: dict[int, str],
    active_pepper_version: int,
) -> None:
    """Échoue rapidement si le chiffrement MFA ou les peppers de clés API sont faibles."""
    _validate_fernet_key(mfa_encryption_key, setting_name="MFA_ENCRYPTION_KEY")

    if not api_key_peppers:
        raise ImproperlyConfigured("API_KEY_PEPPERS must define at least one pepper in production.")

    if active_pepper_version not in api_key_peppers:
        raise ImproperlyConfigured(
            "API_KEY_ACTIVE_PEPPER_VERSION must reference a configured key in API_KEY_PEPPERS."
        )

    for version, pepper in api_key_peppers.items():
        if _is_weak_secret(pepper):
            raise ImproperlyConfigured(
                f"API_KEY_PEPPERS[{version}] must be a strong secret (>= 32 chars) in production."
            )


def validate_production_verification_crypto_settings(
    encryption_keys: dict[int, str],
    active_key_version: int,
    *,
    mfa_encryption_key: str = "",
) -> None:
    """Valide les clés Fernet versionnées dédiées à declared_data en production."""
    if not encryption_keys:
        raise ImproperlyConfigured(
            "VERIFICATION_DATA_ENCRYPTION_KEYS must define at least one key in production."
        )
    if active_key_version not in encryption_keys:
        raise ImproperlyConfigured(
            "VERIFICATION_DATA_ACTIVE_KEY_VERSION must reference a configured key in "
            "VERIFICATION_DATA_ENCRYPTION_KEYS."
        )
    for version, key_value in encryption_keys.items():
        _validate_fernet_key(
            key_value,
            setting_name=f"VERIFICATION_DATA_ENCRYPTION_KEYS[{version}]",
        )
        if mfa_encryption_key and key_value == mfa_encryption_key:
            raise ImproperlyConfigured(
                f"VERIFICATION_DATA_ENCRYPTION_KEYS[{version}] must be distinct from "
                "MFA_ENCRYPTION_KEY."
            )


def validate_production_verification_settings(simulated_scenario: str) -> None:
    """Interdit l'activation d'un scénario de test simulé en production."""
    if str(simulated_scenario or "").strip():
        raise ImproperlyConfigured(
            "VERIFICATION_SIMULATED_SCENARIO must not be set in production."
        )


def validate_production_webhook_crypto_settings(
    encryption_keys: dict[int, str],
    active_key_version: int,
    *,
    mfa_encryption_key: str = "",
    verification_data_encryption_keys: dict[int, str] | None = None,
) -> None:
    """Valide les clés Fernet dédiées aux secrets HMAC webhook en production."""
    if not encryption_keys:
        raise ImproperlyConfigured(
            "WEBHOOK_SECRET_ENCRYPTION_KEYS must define at least one key in production."
        )
    if active_key_version not in encryption_keys:
        raise ImproperlyConfigured(
            "WEBHOOK_SECRET_ACTIVE_KEY_VERSION must reference a configured key in "
            "WEBHOOK_SECRET_ENCRYPTION_KEYS."
        )
    forbidden_keys = set((verification_data_encryption_keys or {}).values())
    if mfa_encryption_key:
        forbidden_keys.add(mfa_encryption_key)
    for version, key_value in encryption_keys.items():
        _validate_fernet_key(
            key_value,
            setting_name=f"WEBHOOK_SECRET_ENCRYPTION_KEYS[{version}]",
        )
        if key_value in forbidden_keys:
            raise ImproperlyConfigured(
                f"WEBHOOK_SECRET_ENCRYPTION_KEYS[{version}] must be distinct from "
                "MFA_ENCRYPTION_KEY and VERIFICATION_DATA_ENCRYPTION_KEYS."
            )


def validate_production_webhook_settings(*, allow_insecure_urls: bool) -> None:
    """Interdit strictement HTTP en clair et les IP privées pour les webhooks en production."""
    if allow_insecure_urls:
        raise ImproperlyConfigured(
            "WEBHOOK_ALLOW_INSECURE_URLS must not be enabled in production."
        )
