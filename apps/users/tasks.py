"""Celery tasks for MFA challenge ledger purging and MFA security alerts (§3.4.C, §3.6)."""

import uuid
from datetime import timedelta

from celery import shared_task
from django.conf import settings
from django.core.mail import send_mail
from django.utils import timezone

from apps.users.models import ConsumedMFAChallenge, User

CONSUMED_CHALLENGE_PURGE_SAFETY_MARGIN = timedelta(hours=1)
DEFAULT_PURGE_BATCH_SIZE = 1000


@shared_task(name="apps.users.tasks.purge_expired_consumed_mfa_challenges")
def purge_expired_consumed_mfa_challenges(batch_size: int = DEFAULT_PURGE_BATCH_SIZE) -> int:
    """Delete expired ConsumedMFAChallenge rows in batches with a 1-hour safety margin (§3.4.C)."""
    cutoff = timezone.now() - CONSUMED_CHALLENGE_PURGE_SAFETY_MARGIN
    total_deleted = 0
    while True:
        batch_ids = list(
            ConsumedMFAChallenge.objects.filter(expires_at__lt=cutoff)
            .order_by("expires_at")
            .values_list("id", flat=True)[:batch_size]
        )
        if not batch_ids:
            break
        deleted_count, _ = ConsumedMFAChallenge.objects.filter(id__in=batch_ids).delete()
        total_deleted += deleted_count
        if len(batch_ids) < batch_size:
            break
    return total_deleted


@shared_task(name="apps.users.tasks.send_mfa_disabled_alert_email")
def send_mfa_disabled_alert_email(user_id: str) -> bool:
    """Send a security alert email after voluntary MFA deactivation (§3.6)."""
    try:
        parsed_id = uuid.UUID(user_id)
    except ValueError:
        return False

    user = User.objects.filter(pk=parsed_id).first()
    if user is None:
        return False

    send_mail(
        subject="SikaID — Alerte de sécurité : MFA désactivé",
        message=(
            "L'authentification à deux facteurs (MFA) a été désactivée sur votre compte SikaID. "
            "Si vous n'êtes pas à l'origine de cette action, réinitialisez immédiatement votre "
            "mot de passe et contactez le support SikaID."
        ),
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[user.email],
        fail_silently=False,
    )
    return True
