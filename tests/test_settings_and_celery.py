"""Tests for settings separation, production guardrails, and Celery wiring."""

import pytest
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from config import celery_app
from config.settings.validators import validate_production_settings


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
