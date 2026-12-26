"""Paramètres Django de base partagés entre tous les environnements SikaID."""

from pathlib import Path
from typing import Any

import environ
from corsheaders.defaults import default_headers
from kombu import Queue

from config.settings.validators import (
    parse_api_key_peppers,
    parse_verification_data_encryption_keys,
    parse_webhook_secret_encryption_keys,
    validate_positive_int_setting,
)

BASE_DIR = Path(__file__).resolve().parent.parent.parent

env = environ.Env()

# Charge le fichier .env local s'il est présent (jamais commité dans Git).
env_file = BASE_DIR / ".env"
if env_file.is_file():
    env.read_env(env_file)


def build_database_config(environment: environ.Env) -> dict[str, Any]:
    """Construit le dictionnaire de base par défaut depuis DATABASE_URL ou POSTGRES_*."""
    if environment("DATABASE_URL", default=""):
        db_config = environment.db("DATABASE_URL")
        db_config["CONN_MAX_AGE"] = environment.int("DB_CONN_MAX_AGE", default=60)
        return db_config

    return {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": environment("POSTGRES_DB", default="sikaid"),
        "USER": environment("POSTGRES_USER", default="sikaid"),
        "PASSWORD": environment("POSTGRES_PASSWORD", default=""),
        "HOST": environment("POSTGRES_HOST", default="db"),
        "PORT": environment("POSTGRES_PORT", default="5432"),
        "CONN_MAX_AGE": environment.int("DB_CONN_MAX_AGE", default=60),
    }


API_VERSION: str = env("SIKAID_API_VERSION", default="0.1.0")
SECRET_KEY: str = env("DJANGO_SECRET_KEY", default="")
SECRET_KEY_FALLBACKS: list[str] = env.list("DJANGO_SECRET_KEY_FALLBACKS", default=[])
DEBUG: bool = False
ALLOWED_HOSTS: list[str] = env.list("DJANGO_ALLOWED_HOSTS", default=[])

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "corsheaders",
    "rest_framework",
    "drf_spectacular",
    "apps.common",
    "apps.users",
    "apps.companies",
    "apps.api_keys",
    "apps.audit_logs",
    "apps.verifications",
    "apps.webhooks",
    "apps.usage",
    "apps.dashboard",
    "apps.billing",
    "apps.internal_admin",
]

MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "apps.users.middleware.SessionTimeoutMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

DATABASES = {
    "default": build_database_config(env),
}

AUTH_USER_MODEL = "users.User"

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# Sessions : plafond absolu de 8h, sérialisation JSON uniquement, inactivité en Étape 6.
SESSION_SERIALIZER = "django.contrib.sessions.serializers.JSONSerializer"
SESSION_COOKIE_AGE = 28800
SESSION_SAVE_EVERY_REQUEST = False
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_DOMAIN = None
SESSION_COOKIE_SECURE = False

CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_DOMAIN = None
CSRF_COOKIE_SECURE = False
CSRF_TRUSTED_ORIGINS: list[str] = env.list("CSRF_TRUSTED_ORIGINS", default=[])

PREAUTH_COOKIE_NAME = "sikaid_preauth"
PREAUTH_COOKIE_PATH = "/api/v1/auth/"
PREAUTH_COOKIE_HTTPONLY = True
PREAUTH_COOKIE_SAMESITE = "Lax"
PREAUTH_COOKIE_SECURE = False

# CORS : ne jamais autoriser les origines génériques sur une API authentifiée.
CORS_ALLOW_ALL_ORIGINS = False
CORS_ALLOWED_ORIGINS: list[str] = env.list("CORS_ALLOWED_ORIGINS", default=[])
CORS_ALLOW_CREDENTIALS = True
CORS_ALLOW_HEADERS: list[str] = list(
    dict.fromkeys([*default_headers, "x-csrftoken", "content-type", "authorization"])
)

# Paramètres cryptographiques : chiffrement TOTP MFA, peppers API Keys et chiffrement declared_data.
MFA_ENCRYPTION_KEY: str = env("MFA_ENCRYPTION_KEY", default="")
API_KEY_PEPPERS: dict[int, str] = parse_api_key_peppers(env.json("API_KEY_PEPPERS", default={}))
API_KEY_ACTIVE_PEPPER_VERSION: int = env.int("API_KEY_ACTIVE_PEPPER_VERSION", default=1)
API_KEY_MAX_ACTIVE_PER_ENV: int = validate_positive_int_setting(
    env.int("API_KEY_MAX_ACTIVE_PER_ENV", default=3),
    setting_name="API_KEY_MAX_ACTIVE_PER_ENV",
)
# Clés Fernet versionnées dédiées au chiffrement au repos de declared_data (rotation sans coupure).
VERIFICATION_DATA_ENCRYPTION_KEYS: dict[int, str] = parse_verification_data_encryption_keys(
    env.json("VERIFICATION_DATA_ENCRYPTION_KEYS", default={})
)
VERIFICATION_DATA_ACTIVE_KEY_VERSION: int = env.int(
    "VERIFICATION_DATA_ACTIVE_KEY_VERSION",
    default=1,
)
VERIFICATION_MAX_DECLARED_DATA_BYTES: int = env.int(
    "VERIFICATION_MAX_DECLARED_DATA_BYTES",
    default=4096,
)
# Clés Fernet versionnées dédiées au chiffrement au repos des secrets HMAC webhook.
WEBHOOK_SECRET_ENCRYPTION_KEYS: dict[int, str] = parse_webhook_secret_encryption_keys(
    env.json("WEBHOOK_SECRET_ENCRYPTION_KEYS", default={})
)
WEBHOOK_SECRET_ACTIVE_KEY_VERSION: int = env.int(
    "WEBHOOK_SECRET_ACTIVE_KEY_VERSION",
    default=1,
)
# Exception HTTP / IP privée autorisée uniquement en dev/test (strictement interdite en prod).
WEBHOOK_ALLOW_INSECURE_URLS: bool = env.bool("WEBHOOK_ALLOW_INSECURE_URLS", default=False)
WEBHOOK_REQUEST_TIMEOUT_SECONDS: float = env.float("WEBHOOK_REQUEST_TIMEOUT_SECONDS", default=10.0)
WEBHOOK_MAX_DELIVERY_ATTEMPTS: int = env.int("WEBHOOK_MAX_DELIVERY_ATTEMPTS", default=5)
WEBHOOK_RETRY_BASE_DELAY_SECONDS: int = env.int("WEBHOOK_RETRY_BASE_DELAY_SECONDS", default=15)
WEBHOOK_RETRY_MAX_DELAY_SECONDS: int = env.int("WEBHOOK_RETRY_MAX_DELAY_SECONDS", default=3600)
WEBHOOK_STALE_DELIVERING_SECONDS: int = env.int("WEBHOOK_STALE_DELIVERING_SECONDS", default=300)
WEBHOOK_STALE_PENDING_SECONDS: int = env.int("WEBHOOK_STALE_PENDING_SECONDS", default=300)
WEBHOOK_RECOVERY_INTERVAL_SECONDS: float = env.float(
    "WEBHOOK_RECOVERY_INTERVAL_SECONDS",
    default=120.0,
)
WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS: int = env.int(
    "WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS",
    default=300,
)
WEBHOOK_MAX_ENDPOINTS_PER_ENV: int = env.int("WEBHOOK_MAX_ENDPOINTS_PER_ENV", default=10)

# E-mails : SMTP par défaut ; console en dev et locmem en test.
EMAIL_BACKEND: str = env(
    "EMAIL_BACKEND",
    default="django.core.mail.backends.smtp.EmailBackend",
)
DEFAULT_FROM_EMAIL: str = env("DEFAULT_FROM_EMAIL", default="no-reply@sikaid.tg")

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"

# Les pièces d'identité restent en stockage privé, jamais exposées via des URL média.
PRIVATE_STORAGE_ROOT = Path(
    env("PRIVATE_STORAGE_ROOT", default=str(BASE_DIR / "private_storage"))
)

# Limites de validation documentaire et politique de rétention provisoire (Phase 3A).
VERIFICATION_MAX_DOCUMENT_BYTES: int = env.int(
    "VERIFICATION_MAX_DOCUMENT_BYTES",
    default=5 * 1024 * 1024,
)
VERIFICATION_ALLOWED_CONTENT_TYPES: tuple[str, ...] = tuple(
    env.list(
        "VERIFICATION_ALLOWED_CONTENT_TYPES",
        default=["image/jpeg", "image/png", "image/webp", "image/heic", "image/heif"],
    )
)
VERIFICATION_MIN_IMAGE_DIMENSION: int = env.int(
    "VERIFICATION_MIN_IMAGE_DIMENSION",
    default=100,
)
VERIFICATION_MAX_IMAGE_DIMENSION: int = env.int(
    "VERIFICATION_MAX_IMAGE_DIMENSION",
    default=8000,
)
VERIFICATION_MAX_IMAGE_PIXELS: int = env.int(
    "VERIFICATION_MAX_IMAGE_PIXELS",
    default=25_000_000,
)
# Durée de rétention provisoire (jours) ; à confirmer selon les obligations légales.
VERIFICATION_DOCUMENT_RETENTION_DAYS: int = env.int(
    "VERIFICATION_DOCUMENT_RETENTION_DAYS",
    default=30,
)

# Limites d'upload Django et bornes multipart pour les vérifications (Phase 3B).
DATA_UPLOAD_MAX_MEMORY_SIZE: int = env.int(
    "DATA_UPLOAD_MAX_MEMORY_SIZE",
    default=1 * 1024 * 1024,
)
FILE_UPLOAD_MAX_MEMORY_SIZE: int = env.int(
    "FILE_UPLOAD_MAX_MEMORY_SIZE",
    default=5 * 1024 * 1024,
)
VERIFICATION_MAX_REQUEST_BYTES: int = env.int(
    "VERIFICATION_MAX_REQUEST_BYTES",
    default=11 * 1024 * 1024,
)
VERIFICATION_MAX_FILES_PER_REQUEST: int = env.int(
    "VERIFICATION_MAX_FILES_PER_REQUEST",
    default=2,
)

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

REST_FRAMEWORK: dict[str, Any] = {
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "login_ip": "20/min",
        "login_email": "10/min",
        "register_ip": "20/min",
        "register_email": "10/min",
        "password_reset_ip": "20/min",
        "password_reset_email": "10/min",
        "verifications_create": env("THROTTLE_VERIFICATIONS_CREATE_RATE", default="30/min"),
        "verifications_read": env("THROTTLE_VERIFICATIONS_READ_RATE", default="120/min"),
    },
}

OPENAPI_DOCS_ENABLED: bool = env.bool("OPENAPI_DOCS_ENABLED", default=False)
OPENAPI_REQUIRE_INTERNAL_STAFF: bool = env.bool("OPENAPI_REQUIRE_INTERNAL_STAFF", default=True)

SPECTACULAR_SETTINGS: dict[str, Any] = {
    "TITLE": "SikaID API",
    "DESCRIPTION": (
        "B2B KYC verification API — document extraction, declared data comparison, "
        "webhooks, usage tracking, and billing."
    ),
    "VERSION": API_VERSION,
    "SERVE_INCLUDE_SCHEMA": False,
    "SERVE_PERMISSIONS": ["apps.common.permissions.IsActiveInternalStaffForDocs"],
    # Résout les collisions de noms d'enums partagés pour garantir un schéma 0 warning.
    "ENUM_NAME_OVERRIDES": {
        "VerificationLifecycleStatusEnum": "apps.verifications.models.VerificationStatus",
        "InvoiceLifecycleStatusEnum": "apps.billing.models.InvoiceStatus",
        "WebhookDeliveryStatusEnum": "apps.webhooks.models.WebhookDeliveryStatus",
        "WebhookEventTypeEnum": "apps.webhooks.models.WebhookEventType",
    },
}

CELERY_BROKER_URL: str = env("CELERY_BROKER_URL", default="redis://redis:6379/0")
CELERY_RESULT_BACKEND: str = env("CELERY_RESULT_BACKEND", default="redis://redis:6379/1")
PREAUTH_REDIS_URL: str = env("PREAUTH_REDIS_URL", default="redis://redis:6379/2")
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_TIMEZONE = TIME_ZONE
CELERY_TASK_TRACK_STARTED = True
CELERY_TASK_ACKS_LATE = True
CELERY_TASK_REJECT_ON_WORKER_LOST = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_WORKER_CONCURRENCY: int = env.int("CELERY_WORKER_CONCURRENCY", default=2)
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_TASK_SOFT_TIME_LIMIT: int = env.int("CELERY_TASK_SOFT_TIME_LIMIT", default=240)
CELERY_TASK_TIME_LIMIT: int = env.int("CELERY_TASK_TIME_LIMIT", default=300)
# visibility_timeout doit dépasser la durée maximale cumulée d'une tâche et de ses retries.
CELERY_BROKER_VISIBILITY_TIMEOUT: int = env.int(
    "CELERY_BROKER_VISIBILITY_TIMEOUT",
    default=3600,
)
CELERY_BROKER_TRANSPORT_OPTIONS: dict[str, Any] = {
    "visibility_timeout": CELERY_BROKER_VISIBILITY_TIMEOUT,
}
CELERY_TASK_DEFAULT_QUEUE = "default"
CELERY_TASK_QUEUES = (
    Queue("default", routing_key="default"),
    Queue("verifications", routing_key="verifications"),
    Queue("webhooks", routing_key="webhooks"),
    Queue("maintenance", routing_key="maintenance"),
)
CELERY_TASK_ROUTES: dict[str, dict[str, str]] = {
    "apps.verifications.tasks.process_verification": {"queue": "verifications"},
    "apps.verifications.tasks.recover_stalled_verifications": {"queue": "maintenance"},
    "apps.verifications.tasks.purge_expired_verification_documents": {"queue": "maintenance"},
    "apps.users.tasks.purge_expired_consumed_mfa_challenges": {"queue": "maintenance"},
    "apps.webhooks.tasks.deliver_webhook": {"queue": "webhooks"},
    "apps.webhooks.tasks.recover_stalled_webhook_deliveries": {"queue": "maintenance"},
}

# Traitement asynchrone des vérifications (Phase 4) : moteur, délais et plafond unique.
VERIFICATION_ENGINE: str = env("VERIFICATION_ENGINE", default="simulated")
# Variante de test du moteur simulé : strictement interdite en production (prod.py).
VERIFICATION_SIMULATED_SCENARIO: str = env("VERIFICATION_SIMULATED_SCENARIO", default="")
# Seuils et tolérance de comparaison champ par champ (Phase 5).
VERIFICATION_MATCH_MIN_CONFIDENCE_STRICT: float = env.float(
    "VERIFICATION_MATCH_MIN_CONFIDENCE_STRICT",
    default=0.85,
)
VERIFICATION_MATCH_MIN_CONFIDENCE_TEXT: float = env.float(
    "VERIFICATION_MATCH_MIN_CONFIDENCE_TEXT",
    default=0.80,
)
# 0 = égalité exacte après normalisation/ordre ; >= 1 = distance max sur noms longs uniquement.
VERIFICATION_NAME_MAX_EDIT_DISTANCE: int = env.int(
    "VERIFICATION_NAME_MAX_EDIT_DISTANCE",
    default=1,
)
VERIFICATION_NAME_MIN_LENGTH_FOR_TOLERANCE: int = env.int(
    "VERIFICATION_NAME_MIN_LENGTH_FOR_TOLERANCE",
    default=6,
)
VERIFICATION_TASK_SOFT_TIME_LIMIT: int = env.int("VERIFICATION_TASK_SOFT_TIME_LIMIT", default=60)
VERIFICATION_TASK_TIME_LIMIT: int = env.int("VERIFICATION_TASK_TIME_LIMIT", default=120)
# Plafond unique cumulé (retries Celery + rattrapages Beat) pour une vérification.
VERIFICATION_MAX_PROCESSING_ATTEMPTS: int = env.int(
    "VERIFICATION_MAX_PROCESSING_ATTEMPTS",
    default=4,
)
VERIFICATION_RETRY_BASE_DELAY_SECONDS: int = env.int(
    "VERIFICATION_RETRY_BASE_DELAY_SECONDS",
    default=10,
)
VERIFICATION_RETRY_MAX_DELAY_SECONDS: int = env.int(
    "VERIFICATION_RETRY_MAX_DELAY_SECONDS",
    default=120,
)
VERIFICATION_STALE_PROCESSING_SECONDS: int = env.int(
    "VERIFICATION_STALE_PROCESSING_SECONDS",
    default=300,
)
VERIFICATION_STALE_PENDING_SECONDS: int = env.int(
    "VERIFICATION_STALE_PENDING_SECONDS",
    default=300,
)
VERIFICATION_PURGE_BATCH_SIZE: int = env.int("VERIFICATION_PURGE_BATCH_SIZE", default=100)
VERIFICATION_RECOVERY_INTERVAL_SECONDS: float = env.float(
    "VERIFICATION_RECOVERY_INTERVAL_SECONDS",
    default=120.0,
)
VERIFICATION_PURGE_INTERVAL_SECONDS: float = env.float(
    "VERIFICATION_PURGE_INTERVAL_SECONDS",
    default=3600.0,
)

# Planification Celery Beat : exécuter STRICTEMENT une seule instance celery_beat par déploiement.
CELERY_BEAT_SCHEDULE: dict[str, Any] = {
    "purge-expired-consumed-mfa-challenges": {
        "task": "apps.users.tasks.purge_expired_consumed_mfa_challenges",
        "schedule": 3600.0,
        "options": {"queue": "maintenance"},
    },
    "recover-stalled-verifications": {
        "task": "apps.verifications.tasks.recover_stalled_verifications",
        "schedule": VERIFICATION_RECOVERY_INTERVAL_SECONDS,
        "options": {"queue": "maintenance"},
    },
    "purge-expired-verification-documents": {
        "task": "apps.verifications.tasks.purge_expired_verification_documents",
        "schedule": VERIFICATION_PURGE_INTERVAL_SECONDS,
        "options": {"queue": "maintenance"},
    },
    "recover-stalled-webhook-deliveries": {
        "task": "apps.webhooks.tasks.recover_stalled_webhook_deliveries",
        "schedule": WEBHOOK_RECOVERY_INTERVAL_SECONDS,
        "options": {"queue": "maintenance"},
    },
}

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {
            "format": "%(asctime)s %(levelname)s %(name)s %(message)s",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "standard",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": env("DJANGO_LOG_LEVEL", default="INFO"),
    },
    "loggers": {
        # Empêche httpx/httpcore de logger en INFO le chemin ou la query des URL webhook.
        "httpx": {
            "level": "WARNING",
        },
        "httpcore": {
            "level": "WARNING",
        },
    },
}
