"""Tâches Celery asynchrones pour la livraison et le rattrapage des webhooks."""

import logging
import uuid

from celery import Task, shared_task

from apps.webhooks.services.delivery import run_webhook_delivery
from apps.webhooks.services.recovery import recover_stalled_webhook_deliveries
from apps.webhooks.services.retry_policy import WEBHOOKS_QUEUE, get_max_delivery_attempts

logger = logging.getLogger(__name__)

MAINTENANCE_QUEUE = "maintenance"


@shared_task(
    bind=True,
    name="apps.webhooks.tasks.deliver_webhook",
    queue=WEBHOOKS_QUEUE,
    acks_late=True,
    reject_on_worker_lost=True,
    ignore_result=True,
)
def deliver_webhook(self: Task, delivery_id: str) -> str:
    """Envoie une livraison webhook signée avec retries exponentiels bornés."""
    try:
        parsed_id = uuid.UUID(str(delivery_id))
    except (TypeError, ValueError):
        logger.warning("Identifiant UUID invalide reçu par la tâche deliver_webhook.")
        return "invalid_id"

    outcome = run_webhook_delivery(parsed_id)
    if outcome.status == "retry_scheduled":
        # +1s pour éviter un réveil worker légèrement antérieur au horodatage next_retry_at.
        countdown = (outcome.retry_countdown or 1) + 1
        raise self.retry(
            countdown=countdown,
            max_retries=get_max_delivery_attempts(),
        )
    return outcome.status


@shared_task(
    name="apps.webhooks.tasks.recover_stalled_webhook_deliveries",
    queue=MAINTENANCE_QUEUE,
    ignore_result=True,
)
def recover_stalled_webhook_deliveries_task() -> dict[str, int]:
    """Tâche périodique Beat rattrapant les livraisons webhook bloquées ou échues."""
    summary = recover_stalled_webhook_deliveries()
    return {
        "requeued_delivering": summary.requeued_delivering,
        "failed_delivering": summary.failed_delivering,
        "requeued_pending": summary.requeued_pending,
        "failed_pending": summary.failed_pending,
    }
