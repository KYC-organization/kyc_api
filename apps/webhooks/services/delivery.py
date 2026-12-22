"""Orchestration d'une tentative de livraison webhook et enfilement Celery."""

import logging
import random
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import httpx

from apps.webhooks.exceptions import WebhookCryptoError
from apps.webhooks.services.crypto import decrypt_webhook_secret
from apps.webhooks.services.http_client import (
    WebhookHTTPResult,
    send_signed_webhook_request,
)
from apps.webhooks.services.retry_policy import (
    ERROR_MAX_ATTEMPTS_EXCEEDED,
    ERROR_SECRET_UNAVAILABLE,
    WEBHOOKS_QUEUE,
    compute_retry_delay_seconds,
)
from apps.webhooks.services.signing import serialize_webhook_payload
from apps.webhooks.services.ssrf import DNSResolver
from apps.webhooks.services.state import (
    AcquiredWebhookDelivery,
    acquire_delivery_for_sending,
    mark_delivery_failed,
    mark_delivery_succeeded,
    schedule_delivery_retry,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DeliveryOutcome:
    """Résultat minimal retourné à la tâche Celery (jamais de secret ni de PII)."""

    status: str
    http_status: int | None = None
    error_code: str = ""
    retry_countdown: int | None = None
    attempt: int = 0


def _decrypt_acquired_secret(
    acquired: AcquiredWebhookDelivery,
    *,
    now: datetime | None,
) -> tuple[str | None, DeliveryOutcome | None]:
    """Déchiffre le secret de l'endpoint ou bascule proprement la livraison en failed."""
    try:
        raw_secret = decrypt_webhook_secret(
            acquired.secret_encrypted,
            acquired.secret_key_version,
        )
        return raw_secret, None
    except WebhookCryptoError:
        logger.error(
            "Échec de déchiffrement du secret webhook pour delivery_id=%s.",
            acquired.delivery_id,
        )
        mark_delivery_failed(
            acquired.delivery_id,
            expected_attempt=acquired.attempt,
            http_status=None,
            error_code=ERROR_SECRET_UNAVAILABLE,
            duration_ms=0,
            now=now,
        )
        outcome = DeliveryOutcome(
            status="failed",
            error_code=ERROR_SECRET_UNAVAILABLE,
            attempt=acquired.attempt,
        )
        return None, outcome


def _handle_succeeded_delivery(
    acquired: AcquiredWebhookDelivery,
    result: WebhookHTTPResult,
    *,
    now: datetime | None,
) -> DeliveryOutcome:
    """Enregistre le succès HTTP 2xx si le fencing sur attempt_count est respecté."""
    updated = mark_delivery_succeeded(
        acquired.delivery_id,
        expected_attempt=acquired.attempt,
        http_status=result.http_status or 200,
        duration_ms=result.duration_ms,
        now=now,
    )
    if not updated:
        return DeliveryOutcome(status="skipped", attempt=acquired.attempt)
    return DeliveryOutcome(
        status="succeeded",
        http_status=result.http_status,
        attempt=acquired.attempt,
    )


def _handle_retryable_delivery(
    acquired: AcquiredWebhookDelivery,
    result: WebhookHTTPResult,
    *,
    now: datetime | None,
    rng: random.Random | None,
) -> DeliveryOutcome:
    """Planifie un retry avec backoff exponentiel borné et jitter."""
    delay = compute_retry_delay_seconds(acquired.attempt, rng=rng)
    scheduled = schedule_delivery_retry(
        acquired.delivery_id,
        expected_attempt=acquired.attempt,
        http_status=result.http_status,
        error_code=result.error_code,
        duration_ms=result.duration_ms,
        retry_delay_seconds=delay,
        now=now,
    )
    if not scheduled:
        return DeliveryOutcome(status="skipped", attempt=acquired.attempt)
    logger.warning(
        "Livraison webhook différée delivery_id=%s attempt=%s/%s status=%s code=%s delay=%ss.",
        acquired.delivery_id,
        acquired.attempt,
        acquired.max_attempts,
        result.http_status,
        result.error_code,
        delay,
    )
    return DeliveryOutcome(
        status="retry_scheduled",
        http_status=result.http_status,
        error_code=result.error_code,
        retry_countdown=delay,
        attempt=acquired.attempt,
    )


def _handle_terminal_failure(
    acquired: AcquiredWebhookDelivery,
    result: WebhookHTTPResult,
    *,
    now: datetime | None,
) -> DeliveryOutcome:
    """Enregistre l'échec définitif (erreur 4xx non réessayable ou plafond atteint)."""
    at_cap = result.retryable and acquired.attempt >= acquired.max_attempts
    final_code = ERROR_MAX_ATTEMPTS_EXCEEDED if at_cap else result.error_code
    failed = mark_delivery_failed(
        acquired.delivery_id,
        expected_attempt=acquired.attempt,
        http_status=result.http_status,
        error_code=final_code,
        duration_ms=result.duration_ms,
        now=now,
    )
    if not failed:
        return DeliveryOutcome(status="skipped", attempt=acquired.attempt)
    logger.warning(
        "Livraison webhook échouée définitivement delivery_id=%s attempt=%s status=%s code=%s.",
        acquired.delivery_id,
        acquired.attempt,
        result.http_status,
        final_code,
    )
    return DeliveryOutcome(
        status="failed",
        http_status=result.http_status,
        error_code=final_code,
        attempt=acquired.attempt,
    )


def run_webhook_delivery(
    delivery_id: uuid.UUID,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver: DNSResolver | None = None,
    now: datetime | None = None,
    rng: random.Random | None = None,
) -> DeliveryOutcome:
    """Exécute une tentative complète de livraison webhook de manière idempotente."""
    acquired = acquire_delivery_for_sending(delivery_id, now=now)
    if acquired is None:
        return DeliveryOutcome(status="skipped")

    raw_secret, crypto_failure = _decrypt_acquired_secret(acquired, now=now)
    if crypto_failure is not None or raw_secret is None:
        return crypto_failure or DeliveryOutcome(status="failed", attempt=acquired.attempt)

    raw_body = serialize_webhook_payload(acquired.payload)
    result = send_signed_webhook_request(
        url=acquired.url,
        event_type=acquired.event_type,
        delivery_id=acquired.delivery_id,
        raw_body=raw_body,
        secret=raw_secret,
        transport=transport,
        resolver=resolver,
    )
    if result.succeeded:
        return _handle_succeeded_delivery(acquired, result, now=now)
    if result.retryable and acquired.attempt < acquired.max_attempts:
        return _handle_retryable_delivery(acquired, result, now=now, rng=rng)
    return _handle_terminal_failure(acquired, result, now=now)


def enqueue_webhook_delivery(
    delivery_id: uuid.UUID,
    *,
    countdown: int | None = None,
) -> bool:
    """Publie la tâche Celery deliver_webhook avec uniquement l'UUID de livraison."""
    from apps.webhooks.tasks import deliver_webhook

    try:
        kwargs: dict[str, Any] = {"args": [str(delivery_id)], "queue": WEBHOOKS_QUEUE}
        if countdown is not None and countdown > 0:
            kwargs["countdown"] = int(countdown)
        deliver_webhook.apply_async(**kwargs)
        return True
    except Exception as exc:
        logger.error(
            "Échec d'enfilement Celery (%s) pour delivery_id=%s ; reprise via rattrapage.",
            type(exc).__name__,
            delivery_id,
        )
        return False
