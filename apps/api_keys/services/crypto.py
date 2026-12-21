"""Génération cryptographique et hachage HMAC-SHA256 avec pepper pour les clés API B2B."""

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from django.conf import settings

from apps.api_keys.exceptions import (
    APIKeyPepperConfigurationError,
    InvalidAPIKeyParametersError,
)
from apps.api_keys.models import APIKeyEnvironment

ENVIRONMENT_PREFIX_MAP: dict[str, str] = {
    APIKeyEnvironment.SANDBOX: "sk_test_",
    APIKeyEnvironment.LIVE: "sk_live_",
}

# 9 octets aléatoires -> 72 bits d'entropie (>= 48 bits), exactement 12 caractères base64 URL-safe.
PREFIX_ID_BYTES = 9
# 32 octets aléatoires -> 256 bits d'entropie (>= 256 bits), 43 caractères base64 URL-safe.
SECRET_BYTES = 32
MAX_PREFIX_GENERATION_ATTEMPTS = 5


@dataclass(frozen=True)
class GeneratedAPIKey:
    """Matériel éphémère de clé API générée ; raw_key est masqué dans repr."""

    prefix: str
    raw_key: str

    def __repr__(self) -> str:
        return f"GeneratedAPIKey(prefix={self.prefix!r}, raw_key='[REDACTED]')"


def generate_api_key_material(environment: str) -> GeneratedAPIKey:
    """Génère une clé API préfixée avec identifiant >=48 bits et secret >=256 bits."""
    env_prefix = ENVIRONMENT_PREFIX_MAP.get(environment)
    if env_prefix is None:
        raise InvalidAPIKeyParametersError(f"Unsupported API key environment: {environment!r}.")

    prefix_id = secrets.token_urlsafe(PREFIX_ID_BYTES)
    secret_part = secrets.token_urlsafe(SECRET_BYTES)
    prefix = f"{env_prefix}{prefix_id}"
    raw_key = f"{prefix}_{secret_part}"
    return GeneratedAPIKey(prefix=prefix, raw_key=raw_key)


def get_pepper_for_version(pepper_version: int) -> str:
    """Retourne le pepper HMAC configuré pour la version demandée."""
    peppers = getattr(settings, "API_KEY_PEPPERS", None)
    if not isinstance(peppers, dict):
        raise APIKeyPepperConfigurationError("API_KEY_PEPPERS setting is not configured.")

    pepper = peppers.get(pepper_version)
    if not isinstance(pepper, str) or not pepper.strip():
        raise APIKeyPepperConfigurationError(
            f"API_KEY_PEPPERS does not contain a valid pepper for version {pepper_version}."
        )
    return pepper


def get_active_pepper_version() -> int:
    """Retourne la version active du pepper après vérification de son existence."""
    active_version = getattr(settings, "API_KEY_ACTIVE_PEPPER_VERSION", None)
    if (
        not isinstance(active_version, int)
        or isinstance(active_version, bool)
        or active_version < 1
    ):
        raise APIKeyPepperConfigurationError(
            "API_KEY_ACTIVE_PEPPER_VERSION must be a positive integer."
        )
    get_pepper_for_version(active_version)
    return active_version


def compute_api_key_hash(raw_key: str, *, pepper_version: int) -> str:
    """Calcule l'empreinte hexadécimale HMAC-SHA256 d'une clé API avec la version de pepper."""
    pepper = get_pepper_for_version(pepper_version)
    return hmac.new(
        pepper.encode("utf-8"),
        raw_key.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_api_key_secret(
    raw_key: str,
    *,
    expected_hash: str,
    pepper_version: int,
) -> bool:
    """Vérifie une clé API brute contre son empreinte HMAC-SHA256 stockée en temps constant."""
    computed_hash = compute_api_key_hash(raw_key, pepper_version=pepper_version)
    return hmac.compare_digest(computed_hash, expected_hash)
