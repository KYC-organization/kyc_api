"""Automated test suite Django settings."""

from config.settings.base import *  # noqa: F403
from config.settings.base import DATABASES, SECRET_KEY, SPECTACULAR_SETTINGS, env

DEBUG = False

if not SECRET_KEY:
    SECRET_KEY = "test-only-insecure-secret-key-do-not-use-in-production"

ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]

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

# Execute Celery tasks synchronously in tests unless explicitly overridden.
CELERY_TASK_ALWAYS_EAGER = True
CELERY_TASK_EAGER_PROPAGATES = True

SPECTACULAR_SETTINGS = {
    **SPECTACULAR_SETTINGS,
    "SERVE_PERMISSIONS": ["rest_framework.permissions.AllowAny"],
}
