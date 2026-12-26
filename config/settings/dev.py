"""Paramètres Django pour le développement local."""

import base64

from config.settings.base import *  # noqa: F403
from config.settings.base import (
    API_KEY_PEPPERS,
    MFA_ENCRYPTION_KEY,
    REST_FRAMEWORK,
    SECRET_KEY,
    SPECTACULAR_SETTINGS,
    VERIFICATION_DATA_ENCRYPTION_KEYS,
    WEBHOOK_SECRET_ENCRYPTION_KEYS,
    env,
)

DEBUG = True

if not SECRET_KEY:
    SECRET_KEY = "dev-only-insecure-secret-key-do-not-use-in-production"

if not MFA_ENCRYPTION_KEY:
    MFA_ENCRYPTION_KEY = base64.urlsafe_b64encode(
        b"dev-only-mfa-encryption-key-32b!"
    ).decode("ascii")

if not API_KEY_PEPPERS:
    API_KEY_PEPPERS = {1: "dev-only-api-key-pepper-v1-do-not-use-in-production"}

if not VERIFICATION_DATA_ENCRYPTION_KEYS:
    VERIFICATION_DATA_ENCRYPTION_KEYS = {
        1: base64.urlsafe_b64encode(b"dev-only-verif-data-key-32bytes!").decode("ascii")
    }

if not WEBHOOK_SECRET_ENCRYPTION_KEYS:
    WEBHOOK_SECRET_ENCRYPTION_KEYS = {
        1: base64.urlsafe_b64encode(b"dev-only-webhook-secret-32bytes!").decode("ascii")
    }

ALLOWED_HOSTS = env.list("DJANGO_ALLOWED_HOSTS", default=["localhost", "127.0.0.1"])
CORS_ALLOWED_ORIGINS = env.list("CORS_ALLOWED_ORIGINS", default=["http://localhost:3000"])
CSRF_TRUSTED_ORIGINS = env.list("CSRF_TRUSTED_ORIGINS", default=["http://localhost:3000"])
EMAIL_BACKEND = env("EMAIL_BACKEND", default="django.core.mail.backends.console.EmailBackend")

REST_FRAMEWORK = {
    **REST_FRAMEWORK,
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
        "rest_framework.renderers.BrowsableAPIRenderer",
    ],
}

# Autorise les développeurs locaux et Frontend à parcourir OpenAPI/Swagger sans connexion manuelle.
OPENAPI_DOCS_ENABLED: bool = env.bool("OPENAPI_DOCS_ENABLED", default=True)
OPENAPI_REQUIRE_INTERNAL_STAFF: bool = env.bool("OPENAPI_REQUIRE_INTERNAL_STAFF", default=False)
SPECTACULAR_SETTINGS = {
    **SPECTACULAR_SETTINGS,
    "SERVE_PERMISSIONS": ["rest_framework.permissions.AllowAny"],
}
