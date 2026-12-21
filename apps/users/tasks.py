"""Tâches Celery de purge des challenges MFA consommés et d'alertes sécurité (§3.4.C, §3.6)."""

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
    """Supprime par lots les ConsumedMFAChallenge expirés avec marge d'une heure (§3.4.C)."""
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
    """Envoie un email d'alerte sécurité après désactivation volontaire de la MFA (§3.6)."""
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


@shared_task(name="apps.users.tasks.send_email_verification_email")
def send_email_verification_email(user_id: str, raw_token: str) -> bool:
    """Envoie le jeton de vérification d'email (24 h, usage unique) au nouvel inscrit (§7.1)."""
    try:
        parsed_id = uuid.UUID(user_id)
    except ValueError:
        return False

    user = User.objects.filter(pk=parsed_id).first()
    if user is None:
        return False

    send_mail(
        subject="SikaID — Vérifiez votre adresse email",
        message=(
            "Bienvenue sur SikaID. Utilisez le jeton ci-dessous pour vérifier votre adresse "
            f"email (valable 24 heures) :\n\n{raw_token}\n"
        ),
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[user.email],
        fail_silently=False,
    )
    return True


@shared_task(name="apps.users.tasks.send_password_reset_email")
def send_password_reset_email(user_id: str, raw_token: str) -> bool:
    """Envoie le jeton de réinitialisation de mot de passe (30 min, usage unique) (§3.6)."""
    try:
        parsed_id = uuid.UUID(user_id)
    except ValueError:
        return False

    user = User.objects.filter(pk=parsed_id).first()
    if user is None:
        return False

    send_mail(
        subject="SikaID — Réinitialisation de votre mot de passe",
        message=(
            "Une demande de réinitialisation de mot de passe a été effectuée pour votre compte "
            "SikaID. Utilisez le jeton ci-dessous (valable 30 minutes) :\n\n"
            f"{raw_token}\n"
        ),
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[user.email],
        fail_silently=False,
    )
    return True
