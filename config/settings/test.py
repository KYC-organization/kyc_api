"""Paramètres Django pour la suite de tests automatisés."""

import base64

from config.settings.base import *  # noqa: F403
from config.settings.base import (
    API_KEY_PEPPERS,
    DATABASES,
    MFA_ENCRYPTION_KEY,
    SECRET_KEY,
    SPECTACULAR_SETTINGS,
    VERIFICATION_DATA_ENCRYPTION_KEYS,
    WEBHOOK_SECRET_ENCRYPTION_KEYS,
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

if not VERIFICATION_DATA_ENCRYPTION_KEYS:
    VERIFICATION_DATA_ENCRYPTION_KEYS = {
        1: base64.urlsafe_b64encode(b"test-only-verif-data-key-32byte!").decode("ascii")
    }

VERIFICATION_DATA_ACTIVE_KEY_VERSION = env.int("VERIFICATION_DATA_ACTIVE_KEY_VERSION", default=1)

if not WEBHOOK_SECRET_ENCRYPTION_KEYS:
    WEBHOOK_SECRET_ENCRYPTION_KEYS = {
        1: base64.urlsafe_b64encode(b"test-only-webhook-key-32-bytes!!").decode("ascii")
    }

WEBHOOK_SECRET_ACTIVE_KEY_VERSION = env.int("WEBHOOK_SECRET_ACTIVE_KEY_VERSION", default=1)

ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]

# URL dédiée sikaid_app utilisée par les tests PostgreSQL à privilèges minimaux.
TEST_APP_DATABASE_URL: str = env("TEST_APP_DATABASE_URL", default="")

# Utilise PostgreSQL si DATABASE_URL est défini (CI/Docker) ; SQLite en mémoire sinon.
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

# Exécute les tâches Celery de façon synchrone en test sauf surcharge explicite (ex. vrai worker).
CELERY_TASK_ALWAYS_EAGER = env.bool("CELERY_TASK_ALWAYS_EAGER", default=True)
CELERY_TASK_EAGER_PROPAGATES = True

OPENAPI_DOCS_ENABLED: bool = env.bool("OPENAPI_DOCS_ENABLED", default=True)
OPENAPI_REQUIRE_INTERNAL_STAFF: bool = env.bool("OPENAPI_REQUIRE_INTERNAL_STAFF", default=False)
SPECTACULAR_SETTINGS = {
    **SPECTACULAR_SETTINGS,
    "SERVE_PERMISSIONS": ["rest_framework.permissions.AllowAny"],
}
