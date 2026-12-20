"""Validation helpers for environment-specific Django settings."""

import base64
from typing import Any

from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured

INSECURE_SECRET_PREFIXES = ("CHANGE_ME", "dev-only", "test-only")
INSECURE_BYTES_PREFIXES = (b"CHANGE_ME", b"dev-only", b"test-only")
MIN_SECRET_KEY_LENGTH = 32


def _is_weak_secret(value: str) -> bool:
    """Return True if a secret string is empty, too short, or uses a placeholder prefix."""
    return (
        not value
        or len(value) < MIN_SECRET_KEY_LENGTH
        or value.startswith(INSECURE_SECRET_PREFIXES)
    )


def _validate_fernet_key(mfa_encryption_key: str) -> None:
    """Validate that MFA_ENCRYPTION_KEY is a real, non-placeholder Fernet key."""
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
    """Parse API_KEY_PEPPERS JSON mapping into an integer-keyed dictionary."""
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
    """Fail fast when mandatory production security settings are missing or weak."""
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
    """Fail fast when production MFA encryption or API key pepper settings are unsafe."""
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
