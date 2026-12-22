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


def _validate_fernet_key(mfa_encryption_key: str) -> None:
    """Valide que MFA_ENCRYPTION_KEY est une vraie clé Fernet non factice."""
    if not mfa_encryption_key or mfa_encryption_key.startswith(INSECURE_SECRET_PREFIXES):
        raise ImproperlyConfigured("MFA_ENCRYPTION_KEY must be set to a valid Fernet key.")

    try:
        key_bytes = mfa_encryption_key.encode("utf-8")
        Fernet(key_bytes)
        decoded = base64.urlsafe_b64decode(key_bytes)
    except (ValueError, TypeError) as exc:
        raise ImproperlyConfigured(
            "MFA_ENCRYPTION_KEY must be a valid 32-byte urlsafe base64 Fernet key."
        ) from exc

    if decoded.startswith(INSECURE_BYTES_PREFIXES):
        raise ImproperlyConfigured(
            "MFA_ENCRYPTION_KEY must not use a dev/test placeholder key in production."
        )


def parse_api_key_peppers(raw_peppers: Any) -> dict[int, str]:
    """Analyse le mapping JSON API_KEY_PEPPERS en dictionnaire indexé par entier."""
    if not isinstance(raw_peppers, dict):
        raise ImproperlyConfigured("API_KEY_PEPPERS must be a JSON object mapping version -> key.")

    peppers: dict[int, str] = {}
    for raw_version, pepper_value in raw_peppers.items():
        try:
            version = int(raw_version)
        except (TypeError, ValueError) as exc:
            raise ImproperlyConfigured(
                f"API_KEY_PEPPERS key {raw_version!r} must be a positive integer."
            ) from exc

        if version < 1:
            raise ImproperlyConfigured("API_KEY_PEPPERS version keys must be >= 1.")
        if not isinstance(pepper_value, str) or not pepper_value.strip():
            raise ImproperlyConfigured(
                f"API_KEY_PEPPERS[{version}] must be a non-empty string."
            )
        peppers[version] = pepper_value

    return peppers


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
    _validate_fernet_key(mfa_encryption_key)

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


def validate_production_verification_settings(simulated_scenario: str) -> None:
    """Interdit l'activation d'un scénario de test simulé en production."""
    if str(simulated_scenario or "").strip():
        raise ImproperlyConfigured(
            "VERIFICATION_SIMULATED_SCENARIO must not be set in production."
        )
