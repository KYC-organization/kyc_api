"""Validation helpers for environment-specific Django settings."""

from django.core.exceptions import ImproperlyConfigured

INSECURE_SECRET_PREFIXES = ("CHANGE_ME", "dev-only", "test-only")
MIN_SECRET_KEY_LENGTH = 32


def validate_production_settings(secret_key: str, allowed_hosts: list[str]) -> None:
    """Fail fast when mandatory production security settings are missing or weak."""
    if (
        not secret_key
        or len(secret_key) < MIN_SECRET_KEY_LENGTH
        or secret_key.startswith(INSECURE_SECRET_PREFIXES)
    ):
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY must be set to a strong secret (>= 32 chars) in production."
        )

    if not allowed_hosts:
        raise ImproperlyConfigured(
            "DJANGO_ALLOWED_HOSTS must define at least one host in production."
        )
