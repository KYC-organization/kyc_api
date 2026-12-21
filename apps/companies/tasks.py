"""Tâches Celery d'envoi d'emails entreprise (planifiées via transaction.on_commit)."""

import logging

from celery import shared_task
from django.conf import settings
from django.core.mail import send_mail

from apps.companies.models import (
    Company,
    CompanyApplication,
    Invitation,
    Membership,
    MembershipStatus,
)

logger = logging.getLogger(__name__)


def _resolve_company_notification_recipients(
    company: Company,
    *,
    extra_email: str = "",
) -> list[str]:
    """Collecte les emails dédupliqués des Owners actifs (et l'email de contact éventuel)."""
    owner_emails = list(
        Membership.objects.filter(
            company=company,
            status=MembershipStatus.ACTIVE,
            role__code="owner",
            user__is_active=True,
        ).values_list("user__email", flat=True)
    )
    candidates = [*owner_emails]
    if extra_email.strip():
        candidates.append(extra_email.strip().lower())
    return list(dict.fromkeys(email for email in candidates if email))


@shared_task(name="apps.companies.tasks.send_company_invitation_email")
def send_company_invitation_email(invitation_id: str, raw_token: str) -> bool:
    """Envoie un email d'invitation d'équipe sans jamais logger le jeton brut ni l'email."""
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
        "Email d'invitation entreprise envoyé pour invitation_id=%s company_id=%s.",
        invitation.id,
        invitation.company_id,
    )
    return True


@shared_task(name="apps.companies.tasks.send_company_application_decision_email")
def send_company_application_decision_email(application_id: str, decision: str) -> bool:
    """Envoie l'email de notification d'approbation ou de refus d'un dossier."""
    application = (
        CompanyApplication.objects.select_related("company")
        .filter(pk=application_id)
        .first()
    )
    if application is None:
        return False

    recipients = _resolve_company_notification_recipients(
        application.company,
        extra_email=application.contact_email,
    )
    if not recipients:
        return False

    label = (
        "onboarding"
        if application.application_type == "onboarding"
        else "passage en production"
    )
    if decision == "approved":
        subject = f"SikaID — Dossier {label} approuvé ({application.company.name})"
        body = (
            f"Votre dossier de {label} pour {application.company.name} a été approuvé.\n"
            f"Statut actuel de votre entreprise : {application.company.status}.\n"
        )
    else:
        subject = f"SikaID — Dossier {label} refusé ({application.company.name})"
        body = (
            f"Votre dossier de {label} pour {application.company.name} a été refusé.\n"
            f"Motif : {application.rejection_reason}\n"
        )

    send_mail(
        subject=subject,
        message=body,
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=recipients,
        fail_silently=False,
    )
    logger.info(
        "Email de décision de dossier envoyé decision=%s application_id=%s company_id=%s.",
        decision,
        application.id,
        application.company_id,
    )
    return True


@shared_task(name="apps.companies.tasks.send_company_status_changed_email")
def send_company_status_changed_email(
    company_id: str,
    new_status: str,
    reason: str = "",
) -> bool:
    """Envoie une notification lorsqu'un opérateur interne suspend ou réactive une entreprise."""
    company = Company.objects.filter(pk=company_id).first()
    if company is None:
        return False

    recipients = _resolve_company_notification_recipients(company)
    if not recipients:
        return False

    subject = f"SikaID — Changement de statut de {company.name} ({new_status})"
    reason_line = f"Motif : {reason}\n" if reason else ""
    body = (
        f"Le statut de votre entreprise {company.name} a été mis à jour : {new_status}.\n"
        f"{reason_line}"
    )

    send_mail(
        subject=subject,
        message=body,
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=recipients,
        fail_silently=False,
    )
    logger.info(
        "Email de changement de statut entreprise envoyé company_id=%s new_status=%s.",
        company.id,
        new_status,
    )
    return True
