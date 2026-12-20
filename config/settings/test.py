"""Automated test suite Django settings."""

import base64

from config.settings.base import *  # noqa: F403
from config.settings.base import (
    API_KEY_PEPPERS,
    DATABASES,
    MFA_ENCRYPTION_KEY,
    SECRET_KEY,
    SPECTACULAR_SETTINGS,
    env,
)

DEBUG = False

if not SECRET_KEY:
    SECRET_KEY = "test-only-insecure-secret-key-do-not-use-in-production"

if not MFA_ENCRYPTION_KEY:
    MFA_ENCRYPTION_KEY = base64.urlsafe_b64encode(
        b"test-only-mfa-encryption-key-32!"
    ).decode("ascii")

if not API_KEY_PEPPERS:
    API_KEY_PEPPERS = {1: "test-only-api-key-pepper-v1-do-not-use-in-production"}

API_KEY_ACTIVE_PEPPER_VERSION = env.int("API_KEY_ACTIVE_PEPPER_VERSION", default=1)

ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]

# Dedicated sikaid_app connection URL used by PostgreSQL least-privilege tests.
TEST_APP_DATABASE_URL: str = env("TEST_APP_DATABASE_URL", default="")

# Use PostgreSQL when DATABASE_URL is provided (CI/Docker); fallback to in-memory SQLite locally.
if not env("DATABASE_URL", default=""):
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": ":memory:",
        }
    }

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.MD5PasswordHasher",
]

EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"

# Execute Celery tasks synchronously in tests unless explicitly overridden.
CELERY_TASK_ALWAYS_EAGER = True
CELERY_TASK_EAGER_PROPAGATES = True

SPECTACULAR_SETTINGS = {
    **SPECTACULAR_SETTINGS,
    "SERVE_PERMISSIONS": ["rest_framework.permissions.AllowAny"],
}
