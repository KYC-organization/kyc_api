"""Paramètres Django de production avec durcissement strict de la sécurité."""

from config.settings.base import *  # noqa: F403
from config.settings.base import (
    ALLOWED_HOSTS,
    API_KEY_ACTIVE_PEPPER_VERSION,
    API_KEY_PEPPERS,
    MFA_ENCRYPTION_KEY,
    SECRET_KEY,
    VERIFICATION_DATA_ACTIVE_KEY_VERSION,
    VERIFICATION_DATA_ENCRYPTION_KEYS,
    VERIFICATION_SIMULATED_SCENARIO,
    WEBHOOK_ALLOW_INSECURE_URLS,
    WEBHOOK_SECRET_ACTIVE_KEY_VERSION,
    WEBHOOK_SECRET_ENCRYPTION_KEYS,
    env,
)
from config.settings.validators import (
    validate_production_crypto_settings,
    validate_production_settings,
    validate_production_verification_crypto_settings,
    validate_production_verification_settings,
    validate_production_webhook_crypto_settings,
    validate_production_webhook_settings,
)

DEBUG = False

validate_production_settings(SECRET_KEY, ALLOWED_HOSTS)
validate_production_crypto_settings(
    MFA_ENCRYPTION_KEY,
    API_KEY_PEPPERS,
    API_KEY_ACTIVE_PEPPER_VERSION,
)
validate_production_verification_crypto_settings(
    VERIFICATION_DATA_ENCRYPTION_KEYS,
    VERIFICATION_DATA_ACTIVE_KEY_VERSION,
    mfa_encryption_key=MFA_ENCRYPTION_KEY,
)
validate_production_verification_settings(VERIFICATION_SIMULATED_SCENARIO)
validate_production_webhook_crypto_settings(
    WEBHOOK_SECRET_ENCRYPTION_KEYS,
    WEBHOOK_SECRET_ACTIVE_KEY_VERSION,
    mfa_encryption_key=MFA_ENCRYPTION_KEY,
    verification_data_encryption_keys=VERIFICATION_DATA_ENCRYPTION_KEYS,
)
validate_production_webhook_settings(allow_insecure_urls=WEBHOOK_ALLOW_INSECURE_URLS)

CORS_ALLOW_ALL_ORIGINS = False
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = env.bool("DJANGO_SECURE_SSL_REDIRECT", default=True)
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
PREAUTH_COOKIE_SECURE = True
SECURE_HSTS_SECONDS = env.int("DJANGO_SECURE_HSTS_SECONDS", default=31536000)
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"

# Documentation OpenAPI désactivée par défaut en prod ; garde staff interne actif+MFA si activée.
OPENAPI_DOCS_ENABLED: bool = env.bool("OPENAPI_DOCS_ENABLED", default=False)
OPENAPI_REQUIRE_INTERNAL_STAFF: bool = True
