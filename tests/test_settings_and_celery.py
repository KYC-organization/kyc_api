"""Tests for settings separation, production guardrails, and Celery wiring."""

import base64

import pyotp
import pytest
from cryptography.fernet import Fernet
from django.apps import apps
from django.conf import settings
from django.contrib.auth.hashers import Argon2PasswordHasher
from django.core.exceptions import ImproperlyConfigured

from config import celery_app
from config.settings import base as base_settings
from config.settings.validators import (
    parse_api_key_peppers,
    validate_production_crypto_settings,
    validate_production_settings,
)


def test_celery_app_uses_expected_name_and_json_serialization() -> None:
    """Celery is wired to Django settings with JSON-only serialization."""
    assert celery_app.main == "sikaid"
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.result_serializer == "json"
    assert "json" in celery_app.conf.accept_content


def test_celery_runs_eagerly_in_test_settings() -> None:
    """Test settings keep Celery eager so unit tests do not require a live broker."""
    assert settings.CELERY_TASK_ALWAYS_EAGER is True
    assert settings.CELERY_TASK_EAGER_PROPAGATES is True


def test_private_storage_is_separate_from_static_root() -> None:
    """Private document storage must never overlap with public static files."""
    assert settings.PRIVATE_STORAGE_ROOT != settings.STATIC_ROOT


def test_password_hashers_use_argon2id_in_base_and_md5_only_in_test() -> None:
    """Base settings enforce Argon2id primary + PBKDF2 fallback; test uses MD5."""
    assert base_settings.PASSWORD_HASHERS == [
        "django.contrib.auth.hashers.Argon2PasswordHasher",
        "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    ]
    assert settings.PASSWORD_HASHERS == ["django.contrib.auth.hashers.MD5PasswordHasher"]

    hasher = Argon2PasswordHasher()
    encoded = hasher.encode("SikaID-Test-Passphrase!99", hasher.salt())
    assert encoded.startswith("argon2$")
    assert hasher.verify("SikaID-Test-Passphrase!99", encoded) is True


def test_session_cookie_and_cors_settings_match_phase2_design() -> None:
    """Sessions, cookies, and CORS follow Phase 2 V3.11 security defaults."""
    assert settings.SESSION_SERIALIZER == "django.contrib.sessions.serializers.JSONSerializer"
    assert settings.SESSION_COOKIE_AGE == 28800
    assert settings.SESSION_SAVE_EVERY_REQUEST is False
    assert settings.SESSION_COOKIE_HTTPONLY is True
    assert settings.SESSION_COOKIE_SAMESITE == "Lax"
    assert settings.CSRF_COOKIE_SAMESITE == "Lax"
    assert settings.PREAUTH_COOKIE_HTTPONLY is True
    assert settings.PREAUTH_COOKIE_SAMESITE == "Lax"

    assert settings.CORS_ALLOW_ALL_ORIGINS is False
    assert settings.CORS_ALLOW_CREDENTIALS is True
    assert settings.MIDDLEWARE[0] == "corsheaders.middleware.CorsMiddleware"
    auth_idx = settings.MIDDLEWARE.index("django.contrib.auth.middleware.AuthenticationMiddleware")
    assert settings.MIDDLEWARE[auth_idx + 1] == "apps.users.middleware.SessionTimeoutMiddleware"

    lower_headers = {header.lower() for header in settings.CORS_ALLOW_HEADERS}
    assert {"x-csrftoken", "content-type", "authorization"}.issubset(lower_headers)


def test_phase2_apps_are_registered_with_custom_user_model() -> None:
    """Phase 2 apps load cleanly and AUTH_USER_MODEL points to users.User."""
    for label in ("common", "users", "companies", "api_keys", "audit_logs"):
        app_config = apps.get_app_config(label)
        assert app_config.name == f"apps.{label}"

    assert settings.AUTH_USER_MODEL == "users.User"


def test_mfa_and_totp_dependencies_are_functional() -> None:
    """Fernet encryption and pyotp TOTP generation work with configured test key."""
    fernet = Fernet(settings.MFA_ENCRYPTION_KEY.encode("utf-8"))
    secret = pyotp.random_base32()
    token = fernet.encrypt(secret.encode("utf-8"))
    assert fernet.decrypt(token).decode("utf-8") == secret
    assert len(pyotp.TOTP(secret).now()) == 6


def test_parse_api_key_peppers_converts_valid_versions() -> None:
    """Valid JSON pepper mappings are converted to integer-keyed dictionaries."""
    parsed = parse_api_key_peppers({"1": "p" * 40, "2": "q" * 40})
    assert parsed == {1: "p" * 40, 2: "q" * 40}


@pytest.mark.parametrize(
    "bad_peppers",
    [
        ["not-a-dict"],
        {"abc": "p" * 40},
        {"0": "p" * 40},
        {"-1": "p" * 40},
        {"1": ""},
        {"1": "   "},
        {"1": 12345},
    ],
)
def test_parse_api_key_peppers_rejects_invalid_structures(bad_peppers: object) -> None:
    """Malformed API_KEY_PEPPERS configurations raise ImproperlyConfigured."""
    with pytest.raises(ImproperlyConfigured):
        parse_api_key_peppers(bad_peppers)


@pytest.mark.parametrize(
    "bad_secret",
    [
        "",
        "short-secret",
        "CHANGE_ME_GENERATE_A_RANDOM_SECRET_AT_LEAST_50_CHARS",
        "dev-only-insecure-secret-key-do-not-use-in-production",
        "test-only-insecure-secret-key-do-not-use-in-production",
    ],
)
def test_validate_production_settings_rejects_weak_secret(bad_secret: str) -> None:
    """Production settings reject empty, short, or placeholder SECRET_KEY values."""
    with pytest.raises(ImproperlyConfigured):
        validate_production_settings(bad_secret, ["api.sikaid.tg"])


def test_validate_production_settings_rejects_empty_allowed_hosts() -> None:
    """Production settings require at least one allowed host."""
    valid_secret = "a" * 48
    with pytest.raises(ImproperlyConfigured):
        validate_production_settings(valid_secret, [])


def test_validate_production_settings_accepts_valid_values() -> None:
    """Production validation passes when SECRET_KEY and ALLOWED_HOSTS are strong."""
    valid_secret = "s" * 48
    validate_production_settings(valid_secret, ["api.sikaid.tg"])


@pytest.mark.parametrize(
    "bad_fernet_key",
    [
        "",
        "not-a-fernet-key",
        "CHANGE_ME_GENERATE_A_VALID_FERNET_KEY",
        base64.urlsafe_b64encode(b"dev-only-mfa-encryption-key-32b!").decode("ascii"),
        base64.urlsafe_b64encode(b"test-only-mfa-encryption-key-32!").decode("ascii"),
    ],
)
def test_validate_production_crypto_settings_rejects_bad_mfa_key(bad_fernet_key: str) -> None:
    """Production crypto validation rejects missing, invalid, or placeholder Fernet keys."""
    with pytest.raises(ImproperlyConfigured):
        validate_production_crypto_settings(bad_fernet_key, {1: "p" * 48}, 1)


def test_validate_production_crypto_settings_rejects_invalid_peppers() -> None:
    """Production crypto validation rejects missing, weak, or unreferenced peppers."""
    valid_fernet_key = Fernet.generate_key().decode("ascii")
    with pytest.raises(ImproperlyConfigured):
        validate_production_crypto_settings(valid_fernet_key, {}, 1)
    with pytest.raises(ImproperlyConfigured):
        validate_production_crypto_settings(valid_fernet_key, {1: "p" * 48}, 2)
    with pytest.raises(ImproperlyConfigured):
        validate_production_crypto_settings(valid_fernet_key, {1: "CHANGE_ME" + "x" * 32}, 1)


def test_validate_production_crypto_settings_accepts_valid_values() -> None:
    """Production crypto validation passes with real Fernet key and strong pepper."""
    valid_fernet_key = Fernet.generate_key().decode("ascii")
    validate_production_crypto_settings(valid_fernet_key, {1: "p" * 48}, 1)
