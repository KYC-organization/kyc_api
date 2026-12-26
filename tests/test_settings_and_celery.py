"""Tests de séparation des paramètres, garde-fous de production et câblage Celery."""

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
    validate_positive_int_setting,
    validate_production_crypto_settings,
    validate_production_settings,
)


def test_celery_app_uses_expected_name_and_json_serialization() -> None:
    """Celery est connecté aux paramètres Django avec sérialisation JSON uniquement."""
    assert celery_app.main == "sikaid"
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.result_serializer == "json"
    assert "json" in celery_app.conf.accept_content


def test_celery_runs_eagerly_in_test_settings() -> None:
    """Les paramètres de test gardent Celery en mode eager sans broker actif."""
    assert settings.CELERY_TASK_ALWAYS_EAGER is True
    assert settings.CELERY_TASK_EAGER_PROPAGATES is True


def test_private_storage_is_separate_from_static_root() -> None:
    """Le stockage privé des documents ne doit jamais recouper les fichiers statiques."""
    assert settings.PRIVATE_STORAGE_ROOT != settings.STATIC_ROOT


def test_password_hashers_use_argon2id_in_base_and_md5_only_in_test() -> None:
    """La base impose Argon2id en primaire et PBKDF2 en secours ; les tests utilisent MD5."""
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
    """Les sessions, cookies et CORS suivent les défauts de sécurité Phase 2 V3.11."""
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
    """Les applications Phase 2 se chargent et AUTH_USER_MODEL pointe vers users.User."""
    for label in ("common", "users", "companies", "api_keys", "audit_logs"):
        app_config = apps.get_app_config(label)
        assert app_config.name == f"apps.{label}"

    assert settings.AUTH_USER_MODEL == "users.User"


def test_mfa_and_totp_dependencies_are_functional() -> None:
    """Le chiffrement Fernet et la génération TOTP pyotp fonctionnent avec la clé de test."""
    fernet = Fernet(settings.MFA_ENCRYPTION_KEY.encode("utf-8"))
    secret = pyotp.random_base32()
    token = fernet.encrypt(secret.encode("utf-8"))
    assert fernet.decrypt(token).decode("utf-8") == secret
    assert len(pyotp.TOTP(secret).now()) == 6


def test_parse_api_key_peppers_converts_valid_versions() -> None:
    """Les mappages JSON valides de peppers sont convertis en dicts à clés entières."""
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
    """Les configurations API_KEY_PEPPERS invalides lèvent ImproperlyConfigured."""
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
    """Les paramètres de prod rejettent un SECRET_KEY vide, court ou générique."""
    with pytest.raises(ImproperlyConfigured):
        validate_production_settings(bad_secret, ["api.sikaid.tg"])


def test_validate_production_settings_rejects_empty_allowed_hosts() -> None:
    """Les paramètres de production exigent au moins un hôte autorisé."""
    valid_secret = "a" * 48
    with pytest.raises(ImproperlyConfigured):
        validate_production_settings(valid_secret, [])


def test_validate_production_settings_accepts_valid_values() -> None:
    """La validation de production réussit avec un SECRET_KEY fort et ALLOWED_HOSTS."""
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
    """La validation crypto de prod rejette une clé Fernet absente, invalide ou générique."""
    with pytest.raises(ImproperlyConfigured):
        validate_production_crypto_settings(bad_fernet_key, {1: "p" * 48}, 1)


def test_validate_production_crypto_settings_rejects_invalid_peppers() -> None:
    """La validation crypto de prod rejette les peppers absents, faibles ou non référencés."""
    valid_fernet_key = Fernet.generate_key().decode("ascii")
    with pytest.raises(ImproperlyConfigured):
        validate_production_crypto_settings(valid_fernet_key, {}, 1)
    with pytest.raises(ImproperlyConfigured):
        validate_production_crypto_settings(valid_fernet_key, {1: "p" * 48}, 2)
    with pytest.raises(ImproperlyConfigured):
        validate_production_crypto_settings(valid_fernet_key, {1: "CHANGE_ME" + "x" * 32}, 1)


def test_validate_production_crypto_settings_accepts_valid_values() -> None:
    """La validation crypto de prod réussit avec une vraie clé Fernet et un pepper fort."""
    valid_fernet_key = Fernet.generate_key().decode("ascii")
    validate_production_crypto_settings(valid_fernet_key, {1: "p" * 48}, 1)


def test_celery_reliability_queues_and_visibility_timeout_coherence() -> None:
    """Vérifie acks_late, files dédiées et visibility_timeout > time_limit total avec retries."""
    assert settings.CELERY_TASK_ACKS_LATE is True
    assert settings.CELERY_TASK_REJECT_ON_WORKER_LOST is True
    assert settings.CELERY_WORKER_PREFETCH_MULTIPLIER == 1
    assert settings.CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP is True

    queue_names = {queue.name for queue in settings.CELERY_TASK_QUEUES}
    assert {"default", "verifications", "webhooks", "maintenance"}.issubset(queue_names)
    for queue in settings.CELERY_TASK_QUEUES:
        assert queue.routing_key == queue.name
    assert settings.CELERY_TASK_ROUTES["apps.verifications.tasks.process_verification"] == {
        "queue": "verifications",
    }
    assert settings.CELERY_TASK_ROUTES["apps.webhooks.tasks.deliver_webhook"] == {
        "queue": "webhooks",
    }
    assert settings.CELERY_TASK_ROUTES[
        "apps.webhooks.tasks.recover_stalled_webhook_deliveries"
    ] == {"queue": "maintenance"}

    soft_limit = settings.VERIFICATION_TASK_SOFT_TIME_LIMIT
    hard_limit = settings.VERIFICATION_TASK_TIME_LIMIT
    global_limit = settings.CELERY_TASK_TIME_LIMIT
    max_attempts = settings.VERIFICATION_MAX_PROCESSING_ATTEMPTS
    base_delay = settings.VERIFICATION_RETRY_BASE_DELAY_SECONDS
    max_delay = settings.VERIFICATION_RETRY_MAX_DELAY_SECONDS
    visibility_timeout = settings.CELERY_BROKER_TRANSPORT_OPTIONS["visibility_timeout"]

    assert 0 < soft_limit < hard_limit <= global_limit
    assert settings.VERIFICATION_STALE_PROCESSING_SECONDS > hard_limit

    # Durée cumulée maximale (toutes tentatives + délais de backoff bornés) < visibility_timeout.
    total_retry_wait = sum(
        min(base_delay * (2**idx), max_delay) for idx in range(max_attempts - 1)
    )
    worst_case_total_seconds = (max_attempts * hard_limit) + total_retry_wait
    assert visibility_timeout > worst_case_total_seconds
    assert visibility_timeout > global_limit


def test_celery_beat_schedule_and_docker_compose_mounts() -> None:
    """Vérifie le planning Beat (file maintenance) et les montages docker-compose worker/beat."""
    from pathlib import Path

    import yaml

    schedule = settings.CELERY_BEAT_SCHEDULE
    assert "recover-stalled-verifications" in schedule
    assert "purge-expired-verification-documents" in schedule
    assert "recover-stalled-webhook-deliveries" in schedule
    assert schedule["recover-stalled-verifications"]["task"] == (
        "apps.verifications.tasks.recover_stalled_verifications"
    )
    assert schedule["recover-stalled-verifications"]["options"] == {"queue": "maintenance"}
    assert schedule["recover-stalled-verifications"]["schedule"] > 0

    assert schedule["purge-expired-verification-documents"]["task"] == (
        "apps.verifications.tasks.purge_expired_verification_documents"
    )
    assert schedule["purge-expired-verification-documents"]["options"] == {"queue": "maintenance"}
    assert schedule["purge-expired-verification-documents"]["schedule"] > 0

    assert schedule["recover-stalled-webhook-deliveries"]["task"] == (
        "apps.webhooks.tasks.recover_stalled_webhook_deliveries"
    )
    assert schedule["recover-stalled-webhook-deliveries"]["options"] == {"queue": "maintenance"}
    assert schedule["recover-stalled-webhook-deliveries"]["schedule"] > 0

    compose_path = Path(settings.BASE_DIR) / "docker-compose.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose["services"]

    # Un seul service celery_beat sans montage private_storage ; worker garde le montage.
    beat_services = [name for name in services if "beat" in name]
    assert beat_services == ["celery_beat"]
    beat_volumes = services["celery_beat"].get("volumes", [])
    assert not any("private_storage" in str(vol) for vol in beat_volumes)

    worker_volumes = services["celery_worker"].get("volumes", [])
    assert any("private_storage" in str(vol) for vol in worker_volumes)
    worker_cmd = " ".join(services["celery_worker"]["command"])
    assert "default,verifications,webhooks,maintenance" in worker_cmd


def test_api_key_max_active_per_env_default_and_validation() -> None:
    """API_KEY_MAX_ACTIVE_PER_ENV vaut 3 par défaut et rejette toute valeur non >= 1."""
    assert base_settings.API_KEY_MAX_ACTIVE_PER_ENV == 3
    assert settings.API_KEY_MAX_ACTIVE_PER_ENV == 3
    assert validate_positive_int_setting(1, setting_name="API_KEY_MAX_ACTIVE_PER_ENV") == 1
    assert validate_positive_int_setting(3, setting_name="API_KEY_MAX_ACTIVE_PER_ENV") == 3

    for bad_value in (0, -1, -10, True, False, "3", 1.5, None):
        with pytest.raises(ImproperlyConfigured):
            validate_positive_int_setting(bad_value, setting_name="API_KEY_MAX_ACTIVE_PER_ENV")

