"""Helpers HTTP partagés (filtres de requête et métadonnées d'audit) pour les vues webhooks."""

import uuid
from typing import Any

from rest_framework.request import Request

from apps.api_keys.models import APIKeyEnvironment
from apps.webhooks.exceptions import WebhookValidationError
from apps.webhooks.models import WebhookDeliveryStatus, WebhookEventType


def extract_request_meta(request: Request) -> dict[str, Any]:
    """Extrait les métadonnées sûres de la requête pour AuditLog sans en-têtes sensibles."""
    return {
        "ip_address": request.META.get("REMOTE_ADDR"),
        "user_agent": request.META.get("HTTP_USER_AGENT", ""),
        "request_id": request.META.get("HTTP_X_REQUEST_ID", ""),
    }


def parse_optional_uuid(raw_value: str | None, *, field_name: str) -> uuid.UUID | None:
    """Parse un paramètre de requête UUID optionnel ou lève 400."""
    if not raw_value:
        return None
    try:
        return uuid.UUID(raw_value.strip())
    except ValueError as exc:
        raise WebhookValidationError(
            f"Le paramètre '{field_name}' doit être un UUID valide.",
            code="INVALID_FILTER_PARAMETER",
        ) from exc


def parse_optional_choice(
    raw_value: str | None,
    *,
    allowed: list[str],
    field_name: str,
) -> str | None:
    """Valide un paramètre de requête énuméré optionnel ou lève 400."""
    if not raw_value:
        return None
    cleaned = raw_value.strip()
    if cleaned not in allowed:
        raise WebhookValidationError(
            f"Valeur invalide pour le paramètre '{field_name}'.",
            code="INVALID_FILTER_PARAMETER",
        )
    return cleaned


def parse_delivery_filters(
    request: Request,
    *,
    allow_environment_param: bool,
) -> dict[str, Any]:
    """Parse et valide les filtres de requête sur l'historique des livraisons."""
    filters: dict[str, Any] = {
        "endpoint_id": parse_optional_uuid(
            request.query_params.get("endpoint_id"),
            field_name="endpoint_id",
        ),
        "verification_id": parse_optional_uuid(
            request.query_params.get("verification_id"),
            field_name="verification_id",
        ),
        "status": parse_optional_choice(
            request.query_params.get("status"),
            allowed=list(WebhookDeliveryStatus.values),
            field_name="status",
        ),
        "event_type": parse_optional_choice(
            request.query_params.get("event_type"),
            allowed=list(WebhookEventType.values),
            field_name="event_type",
        ),
    }
    if allow_environment_param:
        filters["environment"] = parse_optional_choice(
            request.query_params.get("environment"),
            allowed=list(APIKeyEnvironment.values),
            field_name="environment",
        )
    return filters
