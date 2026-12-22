"""Transitions atomiques et audit de la machine à états WebhookDelivery."""

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.webhooks.models import WebhookDelivery, WebhookDeliveryStatus
from apps.webhooks.services.retry_policy import (
    ERROR_ENDPOINT_DISABLED,
    ERROR_MAX_ATTEMPTS_EXCEEDED,
)


@dataclass(frozen=True)
class AcquiredWebhookDelivery:
    """Contexte technique non-PII d'une livraison verrouillée pour tentative d'envoi."""

    delivery_id: uuid.UUID
    company_id: uuid.UUID
    endpoint_id: uuid.UUID
    environment: str
    url: str
    event_type: str
    payload: dict[str, Any]
    secret_encrypted: str
    secret_key_version: int
    attempt: int
    max_attempts: int


def _record_delivery_audit(
    *,
    delivery: WebhookDelivery,
    action: AuditAction,
    outcome: AuditOutcome,
    metadata: dict[str, object],
) -> None:
    """Journalise l'issue finale d'une livraison sans URL complète, secret ni PII."""
    record_audit_event(
        action=action,
        actor_type=AuditActorType.SYSTEM,
        company=delivery.company_id,
        target_type="webhook_delivery",
        target=delivery,
        outcome=outcome,
        metadata={
            "environment": delivery.environment,
            "endpoint_id": str(delivery.endpoint_id),
            "event_type": delivery.event_type,
            **metadata,
        },
    )


def fail_locked_delivery(
    *,
    delivery: WebhookDelivery,
    current_time: datetime,
    error_code: str,
    http_status: int | None = None,
    duration_ms: int | None = None,
) -> None:
    """Bascule une livraison verrouillée en état terminal failed et journalise l'audit."""
    normalized_code = (error_code or "WEBHOOK_DELIVERY_FAILED").strip()[:64]
    delivery.status = WebhookDeliveryStatus.FAILED
    delivery.failed_at = current_time
    delivery.delivered_at = None
    delivery.next_retry_at = None
    delivery.last_http_status = http_status
    delivery.last_error_code = normalized_code
    delivery.last_duration_ms = duration_ms
    delivery.save(
        update_fields=[
            "status",
            "failed_at",
            "delivered_at",
            "next_retry_at",
            "last_http_status",
            "last_error_code",
            "last_duration_ms",
            "updated_at",
        ]
    )
    _record_delivery_audit(
        delivery=delivery,
        action=AuditAction.WEBHOOK_DELIVERY_FAILED,
        outcome=AuditOutcome.FAILURE,
        metadata={
            "attempt": delivery.attempt_count,
            "http_status": http_status,
            "error_code": normalized_code,
        },
    )


def _lock_delivering_for_attempt(
    delivery_id: uuid.UUID,
    expected_attempt: int,
) -> WebhookDelivery | None:
    """Verrouille une livraison en cours de tentative avec fencing sur attempt_count."""
    return (
        WebhookDelivery.objects.select_for_update()
        .filter(
            pk=delivery_id,
            status=WebhookDeliveryStatus.DELIVERING,
            attempt_count=expected_attempt,
        )
        .first()
    )


def _build_acquired_context(delivery: WebhookDelivery) -> AcquiredWebhookDelivery:
    """Construit le contexte immuable envoyé à la phase réseau hors transaction."""
    endpoint = delivery.endpoint
    return AcquiredWebhookDelivery(
        delivery_id=delivery.id,
        company_id=delivery.company_id,
        endpoint_id=endpoint.id,
        environment=delivery.environment,
        url=endpoint.url,
        event_type=delivery.event_type,
        payload=dict(delivery.payload),
        secret_encrypted=endpoint.secret_encrypted,
        secret_key_version=endpoint.secret_key_version,
        attempt=delivery.attempt_count,
        max_attempts=delivery.max_attempts,
    )


def acquire_delivery_for_sending(
    delivery_id: uuid.UUID,
    *,
    now: datetime | None = None,
) -> AcquiredWebhookDelivery | None:
    """Transitionne atomiquement pending -> delivering sous SKIP LOCKED si due."""
    current_time = now or timezone.now()
    with transaction.atomic():
        # Le verrou SKIP LOCKED + garde next_retry_at empêche tout double envoi concurrent
        # ou prématuré entre countdown Celery et rattrapage périodique Beat.
        delivery = (
            WebhookDelivery.objects.select_for_update(skip_locked=True)
            .select_related("endpoint")
            .filter(pk=delivery_id, status=WebhookDeliveryStatus.PENDING)
            .filter(Q(next_retry_at__isnull=True) | Q(next_retry_at__lte=current_time))
            .first()
        )
        if delivery is None:
            return None

        if not delivery.endpoint.is_active or delivery.endpoint.deleted_at is not None:
            fail_locked_delivery(
                delivery=delivery,
                current_time=current_time,
                error_code=ERROR_ENDPOINT_DISABLED,
            )
            return None

        if delivery.attempt_count >= delivery.max_attempts:
            fail_locked_delivery(
                delivery=delivery,
                current_time=current_time,
                error_code=ERROR_MAX_ATTEMPTS_EXCEEDED,
            )
            return None

        delivery.status = WebhookDeliveryStatus.DELIVERING
        delivery.delivering_started_at = current_time
        delivery.next_retry_at = None
        delivery.attempt_count += 1
        delivery.save(
            update_fields=[
                "status",
                "delivering_started_at",
                "next_retry_at",
                "attempt_count",
                "updated_at",
            ]
        )
        return _build_acquired_context(delivery)


def mark_delivery_succeeded(
    delivery_id: uuid.UUID,
    *,
    expected_attempt: int,
    http_status: int,
    duration_ms: int,
    now: datetime | None = None,
) -> bool:
    """Transitionne atomiquement delivering -> succeeded avec fencing sur attempt_count."""
    current_time = now or timezone.now()
    with transaction.atomic():
        delivery = _lock_delivering_for_attempt(delivery_id, expected_attempt)
        if delivery is None:
            return False

        delivery.status = WebhookDeliveryStatus.SUCCEEDED
        delivery.delivered_at = current_time
        delivery.failed_at = None
        delivery.next_retry_at = None
        delivery.last_http_status = http_status
        delivery.last_error_code = ""
        delivery.last_duration_ms = duration_ms
        delivery.save(
            update_fields=[
                "status",
                "delivered_at",
                "failed_at",
                "next_retry_at",
                "last_http_status",
                "last_error_code",
                "last_duration_ms",
                "updated_at",
            ]
        )
        _record_delivery_audit(
            delivery=delivery,
            action=AuditAction.WEBHOOK_DELIVERY_SUCCEEDED,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "attempt": expected_attempt,
                "http_status": http_status,
                "duration_ms": duration_ms,
            },
        )
        return True


def mark_delivery_failed(
    delivery_id: uuid.UUID,
    *,
    expected_attempt: int,
    http_status: int | None,
    error_code: str,
    duration_ms: int | None,
    now: datetime | None = None,
) -> bool:
    """Transitionne atomiquement delivering -> failed avec fencing sur attempt_count."""
    current_time = now or timezone.now()
    with transaction.atomic():
        delivery = _lock_delivering_for_attempt(delivery_id, expected_attempt)
        if delivery is None:
            return False

        fail_locked_delivery(
            delivery=delivery,
            current_time=current_time,
            error_code=error_code,
            http_status=http_status,
            duration_ms=duration_ms,
        )
        return True


def schedule_delivery_retry(
    delivery_id: uuid.UUID,
    *,
    expected_attempt: int,
    http_status: int | None,
    error_code: str,
    duration_ms: int | None,
    retry_delay_seconds: int,
    now: datetime | None = None,
) -> bool:
    """Repasse atomiquement delivering -> pending avec next_retry_at calculé (fencing)."""
    current_time = now or timezone.now()
    normalized_code = (error_code or "WEBHOOK_RETRYABLE_ERROR").strip()[:64]
    with transaction.atomic():
        delivery = _lock_delivering_for_attempt(delivery_id, expected_attempt)
        if delivery is None:
            return False

        delivery.status = WebhookDeliveryStatus.PENDING
        delivery.delivering_started_at = None
        delivery.next_retry_at = current_time + timedelta(seconds=max(1, retry_delay_seconds))
        delivery.last_http_status = http_status
        delivery.last_error_code = normalized_code
        delivery.last_duration_ms = duration_ms
        delivery.save(
            update_fields=[
                "status",
                "delivering_started_at",
                "next_retry_at",
                "last_http_status",
                "last_error_code",
                "last_duration_ms",
                "updated_at",
            ]
        )
        return True
