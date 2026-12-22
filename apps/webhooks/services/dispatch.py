"""Construction de payloads webhook zéro PII et dispatch idempotent post-commit."""

import logging
import uuid
from datetime import datetime
from typing import Any

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.verifications.models import (
    Verification,
    VerificationComparisonResult,
    VerificationStatus,
)
from apps.webhooks.models import (
    WebhookDelivery,
    WebhookEndpoint,
    WebhookEventType,
)
from apps.webhooks.services.delivery import enqueue_webhook_delivery
from apps.webhooks.services.retry_policy import get_max_delivery_attempts

logger = logging.getLogger(__name__)

# Namespace UUID fixe permettant de dériver un event_id déterministe par (verification, event).
_WEBHOOK_EVENT_NAMESPACE = uuid.UUID("c4b7f4a8-2d57-4f88-a7de-4b11f8a22731")
_ALLOWED_FIELD_VERDICT_VALUES = frozenset(VerificationComparisonResult.values)
_ALLOWED_FIELD_VERDICT_KEYS = frozenset(
    {
        "last_name",
        "first_names",
        "date_of_birth",
        "document_number",
        "sex",
        "nationality",
        "expiry_date",
    }
)


def resolve_verification_event_type(status: str) -> str | None:
    """Retourne le type d'événement webhook correspondant à un statut terminal, sinon None."""
    if status == VerificationStatus.COMPLETED:
        return WebhookEventType.VERIFICATION_COMPLETED
    if status == VerificationStatus.FAILED:
        return WebhookEventType.VERIFICATION_FAILED
    return None


def compute_verification_event_id(verification_id: uuid.UUID, event_type: str) -> uuid.UUID:
    """Calcule un UUID déterministe garantissant l'idempotence de (endpoint, event_id)."""
    return uuid.uuid5(_WEBHOOK_EVENT_NAMESPACE, f"verification:{verification_id}:{event_type}")


def _sanitize_field_verdicts(raw_verdicts: Any) -> dict[str, str] | None:
    """Filtre strictement field_verdicts par liste blanche de clés et verdicts (zéro PII)."""
    if not isinstance(raw_verdicts, dict) or not raw_verdicts:
        return None
    cleaned: dict[str, str] = {}
    for key, value in raw_verdicts.items():
        if key in _ALLOWED_FIELD_VERDICT_KEYS and value in _ALLOWED_FIELD_VERDICT_VALUES:
            cleaned[key] = str(value)
    return cleaned or None


def build_verification_webhook_payload(
    verification: Verification,
    *,
    event_id: uuid.UUID,
    event_type: str,
    created_at: datetime | None = None,
) -> dict[str, Any]:
    """Construit le payload JSON webhook en liste blanche stricte sans aucune PII."""
    event_time = created_at or timezone.now()
    raw_metadata = verification.engine_metadata
    metadata = raw_metadata if isinstance(raw_metadata, dict) else {}
    is_simulated = metadata.get("is_simulated")
    return {
        "event_id": str(event_id),
        "event_type": event_type,
        "api_version": str(getattr(settings, "API_VERSION", "0.1.0")),
        "created_at": event_time.isoformat(),
        "environment": verification.environment,
        "data": {
            "verification_id": str(verification.id),
            "external_reference": verification.external_reference or None,
            "mode": verification.mode,
            "document_type": verification.document_type,
            "country": verification.country,
            "status": verification.status,
            "comparison_result": verification.comparison_result or None,
            "field_verdicts": _sanitize_field_verdicts(verification.field_verdicts),
            "is_simulated": is_simulated if isinstance(is_simulated, bool) else None,
            "error_code": verification.error_code or None,
            "completed_at": (
                verification.completed_at.isoformat() if verification.completed_at else None
            ),
            "failed_at": verification.failed_at.isoformat() if verification.failed_at else None,
        },
    }


def _endpoint_subscribes_to_event(endpoint: WebhookEndpoint, event_type: str) -> bool:
    """Retourne True si l'endpoint est abonné à event_type."""
    events = endpoint.subscribed_events
    return isinstance(events, list) and event_type in events


def dispatch_verification_terminal_event(
    verification: Verification,
    *,
    now: datetime | None = None,
) -> list[uuid.UUID]:
    """Crée de façon idempotente les WebhookDelivery dues et les enfile via on_commit."""
    event_type = resolve_verification_event_type(verification.status)
    if event_type is None:
        return []

    active_endpoints = list(
        WebhookEndpoint.objects.for_tenant(verification.company_id, verification.environment)
        .active()
        .order_by("created_at")
    )
    matching_endpoints = [
        ep for ep in active_endpoints if _endpoint_subscribes_to_event(ep, event_type)
    ]
    if not matching_endpoints:
        return []

    current_time = now or timezone.now()
    event_id = compute_verification_event_id(verification.id, event_type)
    payload = build_verification_webhook_payload(
        verification,
        event_id=event_id,
        event_type=event_type,
        created_at=current_time,
    )
    max_attempts = get_max_delivery_attempts()
    created_ids: list[uuid.UUID] = []

    with transaction.atomic():
        for endpoint in matching_endpoints:
            delivery, created = WebhookDelivery.objects.get_or_create(
                endpoint=endpoint,
                event_id=event_id,
                defaults={
                    "company_id": verification.company_id,
                    "environment": verification.environment,
                    "event_type": event_type,
                    "verification_id": verification.id,
                    "payload": payload,
                    "max_attempts": max_attempts,
                },
            )
            if created:
                created_ids.append(delivery.id)
                delivery_id = delivery.id
                transaction.on_commit(lambda did=delivery_id: enqueue_webhook_delivery(did))

    return created_ids
