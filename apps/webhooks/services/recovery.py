"""Service de rattrapage périodique Beat des livraisons webhook bloquées ou en attente."""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.webhooks.models import WebhookDelivery, WebhookDeliveryStatus
from apps.webhooks.services.delivery import enqueue_webhook_delivery
from apps.webhooks.services.retry_policy import (
    ERROR_MAX_ATTEMPTS_EXCEEDED,
    get_stale_delivering_seconds,
    get_stale_pending_seconds,
)
from apps.webhooks.services.state import fail_locked_delivery

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class WebhookRecoverySummary:
    """Compteurs non sensibles d'une passe de rattrapage périodique des webhooks."""

    requeued_delivering: int = 0
    failed_delivering: int = 0
    requeued_pending: int = 0
    failed_pending: int = 0


def _recover_single_stalled_delivering(
    delivery_id: uuid.UUID,
    *,
    expected_attempt: int,
    delivering_cutoff: datetime,
    current_time: datetime,
) -> str:
    """Rattrape une livraison bloquée en delivering avec fencing sur attempt_count."""
    with transaction.atomic():
        delivery = (
            WebhookDelivery.objects.select_for_update(skip_locked=True)
            .filter(
                pk=delivery_id,
                status=WebhookDeliveryStatus.DELIVERING,
                attempt_count=expected_attempt,
                delivering_started_at__lte=delivering_cutoff,
            )
            .first()
        )
        if delivery is None:
            return "skipped"

        if delivery.attempt_count >= delivery.max_attempts:
            fail_locked_delivery(
                delivery=delivery,
                current_time=current_time,
                error_code=ERROR_MAX_ATTEMPTS_EXCEEDED,
                http_status=delivery.last_http_status,
                duration_ms=delivery.last_duration_ms,
            )
            return "failed"

        WebhookDelivery.objects.filter(pk=delivery.id).update(
            status=WebhookDeliveryStatus.PENDING,
            delivering_started_at=None,
            next_retry_at=None,
            updated_at=current_time,
        )
        target_id = delivery.id
        transaction.on_commit(lambda: enqueue_webhook_delivery(target_id))
        return "requeued"


def _recover_single_due_pending(
    delivery_id: uuid.UUID,
    *,
    pending_cutoff: datetime,
    current_time: datetime,
) -> str:
    """Ré-enfile une livraison pending échue ou oubliée (ou l'échoue au plafond)."""
    with transaction.atomic():
        delivery = (
            WebhookDelivery.objects.select_for_update(skip_locked=True)
            .filter(pk=delivery_id, status=WebhookDeliveryStatus.PENDING)
            .filter(
                Q(next_retry_at__lte=current_time)
                | Q(next_retry_at__isnull=True, updated_at__lte=pending_cutoff)
            )
            .first()
        )
        if delivery is None:
            return "skipped"

        if delivery.attempt_count >= delivery.max_attempts:
            fail_locked_delivery(
                delivery=delivery,
                current_time=current_time,
                error_code=ERROR_MAX_ATTEMPTS_EXCEEDED,
                http_status=delivery.last_http_status,
                duration_ms=delivery.last_duration_ms,
            )
            return "failed"

        # Rafraîchit updated_at et efface next_retry_at pour éviter les rafales d'enfilement.
        WebhookDelivery.objects.filter(pk=delivery.id).update(
            next_retry_at=None,
            updated_at=current_time,
        )
        target_id = delivery.id
        transaction.on_commit(lambda: enqueue_webhook_delivery(target_id))
        return "requeued"


def recover_stalled_webhook_deliveries(
    *,
    now: datetime | None = None,
    batch_size: int = 100,
) -> WebhookRecoverySummary:
    """Détecte et rattrape les livraisons webhook bloquées en delivering ou pending échues."""
    current_time = now or timezone.now()
    delivering_cutoff = current_time - timedelta(seconds=get_stale_delivering_seconds())
    pending_cutoff = current_time - timedelta(seconds=get_stale_pending_seconds())

    requeued_delivering = 0
    failed_delivering = 0
    requeued_pending = 0
    failed_pending = 0

    stalled_delivering = list(
        WebhookDelivery.objects.filter(
            status=WebhookDeliveryStatus.DELIVERING,
            delivering_started_at__lte=delivering_cutoff,
        )
        .order_by("delivering_started_at")
        .values_list("id", "attempt_count")[:batch_size]
    )
    for delivery_id, attempt in stalled_delivering:
        outcome = _recover_single_stalled_delivering(
            delivery_id,
            expected_attempt=attempt,
            delivering_cutoff=delivering_cutoff,
            current_time=current_time,
        )
        if outcome == "requeued":
            requeued_delivering += 1
        elif outcome == "failed":
            failed_delivering += 1

    due_pending = list(
        WebhookDelivery.objects.filter(status=WebhookDeliveryStatus.PENDING)
        .filter(
            Q(next_retry_at__lte=current_time)
            | Q(next_retry_at__isnull=True, updated_at__lte=pending_cutoff)
        )
        .order_by("updated_at")
        .values_list("id", flat=True)[:batch_size]
    )
    for delivery_id in due_pending:
        outcome = _recover_single_due_pending(
            delivery_id,
            pending_cutoff=pending_cutoff,
            current_time=current_time,
        )
        if outcome == "requeued":
            requeued_pending += 1
        elif outcome == "failed":
            failed_pending += 1

    return WebhookRecoverySummary(
        requeued_delivering=requeued_delivering,
        failed_delivering=failed_delivering,
        requeued_pending=requeued_pending,
        failed_pending=failed_pending,
    )
