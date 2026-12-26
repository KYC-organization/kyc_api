"""Services support de diagnostic et rejeu contrôlé des livraisons WebhookDelivery."""

import logging
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.db import transaction
from django.db.models import QuerySet
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditAction
from apps.companies.models import CompanyStatus
from apps.internal_admin.exceptions import (
    InternalAdminConflictError,
    InternalAdminNotFoundError,
    InternalAdminValidationError,
)
from apps.internal_admin.services.common import (
    clean_optional_str,
    parse_optional_enum,
    parse_optional_uuid,
    record_internal_admin_audit,
    resolve_internal_period_bounds,
    sanitize_webhook_url_for_support,
)
from apps.webhooks.models import WebhookDelivery, WebhookDeliveryStatus, WebhookEventType
from apps.webhooks.services.delivery import enqueue_webhook_delivery

logger = logging.getLogger(__name__)
MAX_SUPPORT_REPLAY_REASON_LENGTH = 500
_SMALLINT_MAX = 32767


@dataclass(frozen=True)
class SupportWebhookDeliveryFilters:
    """Filtres validés pour la vue support des livraisons WebhookDelivery."""

    company_id: uuid.UUID | None = None
    environment: str | None = None
    status: str | None = None
    event_type: str | None = None
    endpoint_id: uuid.UUID | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None


def parse_support_webhook_filters(query: Mapping[str, Any]) -> SupportWebhookDeliveryFilters:
    """Valide les filtres support sur les livraisons webhook."""
    date_from, date_to = resolve_internal_period_bounds(
        query,
        default_period=False,
        enforce_max_range=False,
    )
    return SupportWebhookDeliveryFilters(
        company_id=parse_optional_uuid(query.get("company_id"), field_name="company_id"),
        environment=parse_optional_enum(
            query.get("environment"),
            allowed=APIKeyEnvironment.values,
            field_name="environment",
        ),
        status=parse_optional_enum(
            query.get("status"),
            allowed=WebhookDeliveryStatus.values,
            field_name="status",
        ),
        event_type=parse_optional_enum(
            query.get("event_type"),
            allowed=WebhookEventType.values,
            field_name="event_type",
        ),
        endpoint_id=parse_optional_uuid(query.get("endpoint_id"), field_name="endpoint_id"),
        date_from=date_from,
        date_to=date_to,
    )


def list_support_webhook_deliveries(
    filters: SupportWebhookDeliveryFilters,
) -> QuerySet[WebhookDelivery]:
    """Retourne les livraisons webhook filtrées avec leur endpoint préchargé."""
    queryset = WebhookDelivery.objects.select_related("endpoint")
    exact_filters = {
        "company_id": filters.company_id,
        "environment": filters.environment,
        "status": filters.status,
        "event_type": filters.event_type,
        "endpoint_id": filters.endpoint_id,
        "created_at__gte": filters.date_from,
        "created_at__lt": filters.date_to,
    }
    active = {key: value for key, value in exact_filters.items() if value is not None}
    if active:
        queryset = queryset.filter(**active)
    return queryset.order_by("-created_at")


def get_support_webhook_delivery_detail(delivery_id: uuid.UUID) -> WebhookDelivery:
    """Retourne une livraison webhook par UUID ou lève 404."""
    delivery = (
        WebhookDelivery.objects.select_related("endpoint")
        .filter(pk=delivery_id)
        .first()
    )
    if delivery is None:
        raise InternalAdminNotFoundError(
            "Livraison webhook introuvable.",
            code="WEBHOOK_DELIVERY_NOT_FOUND",
        )
    return delivery


def serialize_support_webhook_delivery(delivery: WebhookDelivery) -> dict[str, Any]:
    """Projette une livraison webhook sans secret et avec URL nettoyée de toute query."""
    endpoint = delivery.endpoint
    return {
        "id": str(delivery.id),
        "company_id": str(delivery.company_id),
        "endpoint_id": str(endpoint.id),
        "endpoint_url": sanitize_webhook_url_for_support(endpoint.url),
        "endpoint_is_active": endpoint.is_active,
        "endpoint_deleted": endpoint.deleted_at is not None,
        "environment": delivery.environment,
        "event_id": str(delivery.event_id),
        "event_type": delivery.event_type,
        "verification_id": str(delivery.verification_id) if delivery.verification_id else None,
        "status": delivery.status,
        "attempt_count": delivery.attempt_count,
        "max_attempts": delivery.max_attempts,
        "next_retry_at": delivery.next_retry_at.isoformat() if delivery.next_retry_at else None,
        "last_http_status": delivery.last_http_status,
        "last_error_code": delivery.last_error_code,
        "last_duration_ms": delivery.last_duration_ms,
        "delivered_at": delivery.delivered_at.isoformat() if delivery.delivered_at else None,
        "failed_at": delivery.failed_at.isoformat() if delivery.failed_at else None,
        "created_at": delivery.created_at.isoformat(),
        "updated_at": delivery.updated_at.isoformat(),
    }


def _validate_replay_reason(reason: str | None) -> str:
    """Valide le motif obligatoire d'un rejeu webhook support."""
    normalized = clean_optional_str(reason)
    if normalized is None:
        raise InternalAdminValidationError(
            "Un motif explicite de rejeu est obligatoire.",
            code="SUPPORT_REPLAY_REASON_REQUIRED",
        )
    if len(normalized) > MAX_SUPPORT_REPLAY_REASON_LENGTH:
        raise InternalAdminValidationError(
            f"Le motif de rejeu ne doit pas dépasser "
            f"{MAX_SUPPORT_REPLAY_REASON_LENGTH} caractères.",
            code="SUPPORT_REPLAY_REASON_TOO_LONG",
        )
    return normalized


def _ensure_delivery_replayable(delivery: WebhookDelivery) -> None:
    """Vérifie entreprise non closed, endpoint actif non supprimé et statut failed."""
    if delivery.company.status == CompanyStatus.CLOSED:
        raise InternalAdminConflictError(
            "Impossible de rejouer un webhook pour une entreprise fermée.",
            code="COMPANY_CLOSED",
        )
    if not delivery.endpoint.is_active or delivery.endpoint.deleted_at is not None:
        raise InternalAdminConflictError(
            "L'endpoint webhook cible est inactif ou supprimé.",
            code="WEBHOOK_ENDPOINT_INACTIVE",
        )
    if delivery.status != WebhookDeliveryStatus.FAILED:
        raise InternalAdminConflictError(
            "Seule une livraison en statut failed peut être rejouée.",
            code="WEBHOOK_DELIVERY_NOT_FAILED",
        )
    if delivery.attempt_count >= _SMALLINT_MAX:
        raise InternalAdminConflictError(
            "Nombre maximal technique de tentatives atteint pour cette livraison.",
            code="WEBHOOK_DELIVERY_ATTEMPT_LIMIT",
        )


def _reset_delivery_for_replay(delivery: WebhookDelivery, *, now_utc: datetime) -> int:
    """Réarme une livraison failed en pending dans le strict respect des CHECK PostgreSQL."""
    previous_attempts = delivery.attempt_count
    delivery.max_attempts = previous_attempts + 1
    delivery.status = WebhookDeliveryStatus.PENDING
    delivery.failed_at = None
    delivery.delivered_at = None
    delivery.delivering_started_at = None
    delivery.next_retry_at = now_utc
    delivery.save(
        update_fields=[
            "max_attempts",
            "status",
            "failed_at",
            "delivered_at",
            "delivering_started_at",
            "next_retry_at",
            "updated_at",
        ]
    )
    return previous_attempts


def _record_replay_audit(
    *,
    delivery: WebhookDelivery,
    actor_user: Any,
    previous_attempts: int,
    reason: str,
    request_id: str,
) -> None:
    """Journalise le rejeu webhook support sans secret ni URL à query string."""
    record_internal_admin_audit(
        action=AuditAction.INTERNAL_SUPPORT_WEBHOOK_REPLAYED,
        actor_user=actor_user,
        company=delivery.company_id,
        target_type="webhook_delivery",
        target=delivery,
        metadata={
            "delivery_id": str(delivery.id),
            "endpoint_id": str(delivery.endpoint_id),
            "previous_attempts": previous_attempts,
            "new_max_attempts": delivery.max_attempts,
            "reason": reason,
        },
        request_id=request_id,
    )


def replay_failed_webhook_delivery(
    *,
    delivery_id: uuid.UUID,
    actor_user: Any,
    reason: str | None,
    request_id: str = "",
) -> WebhookDelivery:
    """Repasse une livraison failed en pending sous verrou et enfile Celery on_commit."""
    valid_reason = _validate_replay_reason(reason)
    now_utc = timezone.now()

    with transaction.atomic():
        delivery = (
            WebhookDelivery.objects.select_for_update()
            .select_related("endpoint", "company")
            .filter(pk=delivery_id)
            .first()
        )
        if delivery is None:
            raise InternalAdminNotFoundError(
                "Livraison webhook introuvable.",
                code="WEBHOOK_DELIVERY_NOT_FOUND",
            )
        _ensure_delivery_replayable(delivery)
        previous_attempts = _reset_delivery_for_replay(delivery, now_utc=now_utc)
        _record_replay_audit(
            delivery=delivery,
            actor_user=actor_user,
            previous_attempts=previous_attempts,
            reason=valid_reason,
            request_id=request_id,
        )
        transaction.on_commit(lambda target_id=delivery.id: enqueue_webhook_delivery(target_id))

    logger.info("Rejeu webhook programmé delivery_id=%s", delivery.id)
    return delivery
