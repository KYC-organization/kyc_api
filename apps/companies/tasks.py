"""Celery tasks for company invitation emails (scheduled strictly via transaction.on_commit)."""

import logging

from celery import shared_task
from django.conf import settings
from django.core.mail import send_mail

from apps.companies.models import Invitation

logger = logging.getLogger(__name__)


@shared_task(name="apps.companies.tasks.send_company_invitation_email")
def send_company_invitation_email(invitation_id: str, raw_token: str) -> bool:
    """Send a company team invitation email without ever logging the raw token or email."""
    invitation = (
        Invitation.objects.select_related("company", "role")
        .filter(pk=invitation_id)
        .first()
    )
    if invitation is None:
        return False

    send_mail(
        subject=f"SikaID — Invitation à rejoindre {invitation.company.name}",
        message=(
            f"Vous avez été invité à rejoindre {invitation.company.name} "
            f"avec le rôle {invitation.role.name}.\n"
            f"Jeton d'invitation (valable jusqu'au {invitation.expires_at.isoformat()}) : "
            f"{raw_token}\n"
        ),
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[invitation.email],
        fail_silently=False,
    )
    logger.info(
        "Dispatched company invitation email for invitation_id=%s company_id=%s.",
        invitation.id,
        invitation.company_id,
    )
    return True
