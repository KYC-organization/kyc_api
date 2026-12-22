"""Initialisation idempotente des données de référence canoniques APIKeyScope B2B."""

from dataclasses import dataclass
from typing import Any

from django.apps import apps as django_apps
from django.db import DEFAULT_DB_ALIAS


@dataclass(frozen=True)
class APIKeyScopeSpec:
    """Spécification déclarative d'un APIKeyScope canonique."""

    code: str
    description: str


CANONICAL_API_KEY_SCOPE_SPECS: tuple[APIKeyScopeSpec, ...] = (
    APIKeyScopeSpec(
        code="api_key:whoami",
        description="Inspect current API key metadata and granted scopes.",
    ),
    APIKeyScopeSpec(
        code="verifications:create",
        description="Submit new identity document verification requests.",
    ),
    APIKeyScopeSpec(
        code="verifications:read",
        description="Read verification request status and extraction results.",
    ),
    APIKeyScopeSpec(
        code="webhooks:read",
        description="Read webhook configuration and delivery history.",
    ),
    APIKeyScopeSpec(
        code="usage:read",
        description="Read usage records and consumption aggregations.",
    ),
)


def seed_api_key_scopes(
    apps_registry: Any = None,
    using: str = DEFAULT_DB_ALIAS,
) -> None:
    """Insère ou met à jour de façon idempotente les APIKeyScope canoniques."""
    registry = apps_registry or django_apps
    scope_model = registry.get_model("api_keys", "APIKeyScope")

    for spec in CANONICAL_API_KEY_SCOPE_SPECS:
        scope_model.objects.using(using).update_or_create(
            code=spec.code,
            defaults={
                "description": spec.description,
                "is_active": True,
            },
        )
