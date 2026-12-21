"""Couche service pour les clés API B2B (cryptographie, initialisation et cycle de vie)."""

from apps.api_keys.services.crypto import (
    GeneratedAPIKey,
    compute_api_key_hash,
    generate_api_key_material,
    get_active_pepper_version,
    verify_api_key_secret,
)
from apps.api_keys.services.lifecycle import (
    APIKeyCreationResult,
    APIKeyRotationResult,
    AuditRequestContext,
    PostLockGuard,
    create_api_key,
    expire_due_api_keys,
    revoke_api_key,
    rotate_api_key,
)
from apps.api_keys.services.seed import seed_api_key_scopes

__all__ = [
    "APIKeyCreationResult",
    "APIKeyRotationResult",
    "AuditRequestContext",
    "GeneratedAPIKey",
    "PostLockGuard",
    "compute_api_key_hash",
    "create_api_key",
    "expire_due_api_keys",
    "generate_api_key_material",
    "get_active_pepper_version",
    "revoke_api_key",
    "rotate_api_key",
    "seed_api_key_scopes",
    "verify_api_key_secret",
]
