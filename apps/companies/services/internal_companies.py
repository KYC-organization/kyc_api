"""Services internes SikaID pour la revue des dossiers et les transitions de statut."""

import uuid
from dataclasses import dataclass
from datetime import datetime

from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.exceptions import (
    ApplicationStateError,
    CompanyClosedError,
    InternalResourceNotFoundError,
    InvalidCompanyTransitionError,
)
from apps.companies.internal_permissions import verify_internal_access_post_lock
from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
    CompanyStatus,
)
from apps.companies.tasks import (
    send_company_application_decision_email,
    send_company_status_changed_email,
)
from apps.users.models import User

REVIEWABLE_APPLICATION_STATUSES: frozenset[str] = frozenset(
    {CompanyApplicationStatus.SUBMITTED, CompanyApplicationStatus.UNDER_REVIEW}
)
SUSPENDABLE_COMPANY_STATUSES: frozenset[str] = frozenset(
    {CompanyStatus.SANDBOX, CompanyStatus.ACTIVE}
)
REACTIVATION_TARGET_STATUSES: frozenset[str] = frozenset(
    {CompanyStatus.SANDBOX, CompanyStatus.ACTIVE}
)


@dataclass(frozen=True)
class ApplicationReviewResult:
    """Résultat validé d'une approbation ou d'un refus interne de CompanyApplication."""

    application: CompanyApplication
    company: Company


def _lock_company_actor_and_application(
    *,
    application_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    required_permission: str,
) -> tuple[Company, User, CompanyApplication]:
    """Verrouille Company -> User -> RBAC interne post-verrou -> CompanyApplication (§3.7)."""
    company_id = (
        CompanyApplication.objects.filter(pk=application_id)
        .values_list("company_id", flat=True)
        .first()
    )
    if company_id is None:
        raise InternalResourceNotFoundError("Dossier introuvable.")

    locked_company = Company.objects.select_for_update().get(pk=company_id)
    locked_actor = User.objects.select_for_update().get(pk=actor_id)
    verify_internal_access_post_lock(
        actor=locked_actor,
        session_hash=session_hash,
        session_mfa_verified_at=session_mfa_verified_at,
        required_permission=required_permission,
    )
    locked_application = (
        CompanyApplication.objects.select_for_update()
        .filter(pk=application_id, company=locked_company)
        .first()
    )
    if locked_application is None:
        raise InternalResourceNotFoundError("Dossier introuvable.")
    return locked_company, locked_actor, locked_application


def _review_company_application(
    *,
    application_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    required_permission: str,
    expected_application_type: str,
    expected_company_status: str,
    decision: str,
    target_company_status: str | None,
    rejection_reason: str,
    audit_action: str,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> ApplicationReviewResult:
    """Moteur atomique partagé de revue des dossiers d'onboarding et de passage en production."""
    cleaned_reason = rejection_reason.strip()
    if decision == "rejected" and not cleaned_reason:
        raise ApplicationStateError("Un motif de refus est obligatoire.")
    current_time = now or timezone.now()

    with transaction.atomic():
        locked_company, locked_actor, locked_application = _lock_company_actor_and_application(
            application_id=application_id,
            actor_id=actor_id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission=required_permission,
        )

        if locked_company.status == CompanyStatus.CLOSED:
            raise CompanyClosedError()
        if locked_application.application_type != expected_application_type:
            raise ApplicationStateError(
                "Le type de dossier ne correspond pas à cette action de validation."
            )
        if locked_application.status not in REVIEWABLE_APPLICATION_STATUSES:
            raise ApplicationStateError(
                f"Le dossier au statut '{locked_application.status}' ne peut pas être traité."
            )
        if locked_company.status != expected_company_status:
            raise InvalidCompanyTransitionError(
                f"Le statut '{locked_company.status}' de l'entreprise est incompatible."
            )

        previous_company_status = locked_company.status
        locked_application.reviewed_by = locked_actor
        locked_application.reviewed_at = current_time
        if decision == "approved":
            locked_application.status = CompanyApplicationStatus.APPROVED
            locked_application.rejection_reason = ""
            assert target_company_status is not None
            locked_company.status = target_company_status
            locked_company.save(update_fields=["status", "updated_at"])
        else:
            locked_application.status = CompanyApplicationStatus.REJECTED
            locked_application.rejection_reason = cleaned_reason

        locked_application.save(
            update_fields=[
                "status",
                "reviewed_by",
                "reviewed_at",
                "rejection_reason",
                "updated_at",
            ]
        )

        metadata: dict[str, object] = {
            "application_id": str(locked_application.id),
            "application_type": locked_application.application_type,
            "previous_company_status": previous_company_status,
            "new_company_status": locked_company.status,
        }
        if decision == "rejected":
            metadata["rejection_reason"] = cleaned_reason

        record_audit_event(
            action=audit_action,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="company_application",
            target=locked_application,
            outcome=AuditOutcome.SUCCESS,
            metadata=metadata,
            **request_meta,
        )

        app_id_str = str(locked_application.id)
        transaction.on_commit(
            lambda: send_company_application_decision_email.delay(app_id_str, decision)
        )

    return ApplicationReviewResult(application=locked_application, company=locked_company)


def approve_onboarding_application(
    *,
    application_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> ApplicationReviewResult:
    """Approuve un dossier d'onboarding et passe l'entreprise de pending_validation à sandbox."""
    return _review_company_application(
        application_id=application_id,
        actor_id=actor_id,
        session_hash=session_hash,
        session_mfa_verified_at=session_mfa_verified_at,
        required_permission="internal.companies.validate_onboarding",
        expected_application_type=CompanyApplicationType.ONBOARDING,
        expected_company_status=CompanyStatus.PENDING_VALIDATION,
        decision="approved",
        target_company_status=CompanyStatus.SANDBOX,
        rejection_reason="",
        audit_action=AuditAction.COMPANY_ONBOARDING_APPROVED,
        request_meta=request_meta,
        now=now,
    )


def reject_onboarding_application(
    *,
    application_id: uuid.UUID,
    actor_id: uuid.UUID,
    rejection_reason: str,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> ApplicationReviewResult:
    """Refuse un dossier d'onboarding tout en laissant l'entreprise en pending_validation."""
    return _review_company_application(
        application_id=application_id,
        actor_id=actor_id,
        session_hash=session_hash,
        session_mfa_verified_at=session_mfa_verified_at,
        required_permission="internal.companies.validate_onboarding",
        expected_application_type=CompanyApplicationType.ONBOARDING,
        expected_company_status=CompanyStatus.PENDING_VALIDATION,
        decision="rejected",
        target_company_status=None,
        rejection_reason=rejection_reason,
        audit_action=AuditAction.COMPANY_ONBOARDING_REJECTED,
        request_meta=request_meta,
        now=now,
    )


def approve_production_application(
    *,
    application_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> ApplicationReviewResult:
    """Approuve un dossier de passage en production et passe l'entreprise de sandbox à active."""
    return _review_company_application(
        application_id=application_id,
        actor_id=actor_id,
        session_hash=session_hash,
        session_mfa_verified_at=session_mfa_verified_at,
        required_permission="internal.companies.approve_production",
        expected_application_type=CompanyApplicationType.PRODUCTION_UPGRADE,
        expected_company_status=CompanyStatus.SANDBOX,
        decision="approved",
        target_company_status=CompanyStatus.ACTIVE,
        rejection_reason="",
        audit_action=AuditAction.COMPANY_PRODUCTION_APPROVED,
        request_meta=request_meta,
        now=now,
    )


def reject_production_application(
    *,
    application_id: uuid.UUID,
    actor_id: uuid.UUID,
    rejection_reason: str,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> ApplicationReviewResult:
    """Refuse un dossier de passage en production tout en gardant l'entreprise en sandbox."""
    return _review_company_application(
        application_id=application_id,
        actor_id=actor_id,
        session_hash=session_hash,
        session_mfa_verified_at=session_mfa_verified_at,
        required_permission="internal.companies.approve_production",
        expected_application_type=CompanyApplicationType.PRODUCTION_UPGRADE,
        expected_company_status=CompanyStatus.SANDBOX,
        decision="rejected",
        target_company_status=None,
        rejection_reason=rejection_reason,
        audit_action=AuditAction.COMPANY_PRODUCTION_REJECTED,
        request_meta=request_meta,
        now=now,
    )


def suspend_company(
    *,
    company_id: uuid.UUID,
    actor_id: uuid.UUID,
    reason: str,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
) -> Company:
    """Suspend une entreprise sandbox ou active sous verrouillage canonique Company -> User."""
    cleaned_reason = reason.strip()
    if not cleaned_reason:
        raise InvalidCompanyTransitionError("Un motif de suspension est obligatoire.")

    with transaction.atomic():
        locked_company = Company.objects.select_for_update().filter(pk=company_id).first()
        if locked_company is None:
            raise InternalResourceNotFoundError("Entreprise introuvable.")
        locked_actor = User.objects.select_for_update().get(pk=actor_id)
        verify_internal_access_post_lock(
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="internal.companies.manage_status",
        )

        if locked_company.status == CompanyStatus.CLOSED:
            raise CompanyClosedError()
        if locked_company.status not in SUSPENDABLE_COMPANY_STATUSES:
            raise InvalidCompanyTransitionError(
                f"Impossible de suspendre une entreprise au statut '{locked_company.status}'."
            )

        previous_status = locked_company.status
        locked_company.status = CompanyStatus.SUSPENDED
        locked_company.save(update_fields=["status", "updated_at"])

        record_audit_event(
            action=AuditAction.COMPANY_SUSPENDED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="company",
            target=locked_company,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "previous_status": previous_status,
                "new_status": CompanyStatus.SUSPENDED,
                "reason": cleaned_reason,
            },
            **request_meta,
        )

        company_id_str = str(locked_company.id)
        transaction.on_commit(
            lambda: send_company_status_changed_email.delay(
                company_id_str,
                CompanyStatus.SUSPENDED,
                cleaned_reason,
            )
        )

    return locked_company


def reactivate_company(
    *,
    company_id: uuid.UUID,
    actor_id: uuid.UUID,
    target_status: str,
    reason: str,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
) -> Company:
    """Réactive une entreprise suspendue vers le statut sandbox ou active (§7.2)."""
    cleaned_reason = reason.strip()
    if target_status not in REACTIVATION_TARGET_STATUSES:
        raise InvalidCompanyTransitionError(
            "Le statut cible de réactivation doit être 'sandbox' ou 'active'."
        )

    with transaction.atomic():
        locked_company = Company.objects.select_for_update().filter(pk=company_id).first()
        if locked_company is None:
            raise InternalResourceNotFoundError("Entreprise introuvable.")
        locked_actor = User.objects.select_for_update().get(pk=actor_id)
        verify_internal_access_post_lock(
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="internal.companies.manage_status",
        )

        if locked_company.status == CompanyStatus.CLOSED:
            raise CompanyClosedError()
        if locked_company.status != CompanyStatus.SUSPENDED:
            raise InvalidCompanyTransitionError(
                f"Impossible de réactiver une entreprise au statut '{locked_company.status}'."
            )

        locked_company.status = target_status
        locked_company.save(update_fields=["status", "updated_at"])

        record_audit_event(
            action=AuditAction.COMPANY_REACTIVATED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="company",
            target=locked_company,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "previous_status": CompanyStatus.SUSPENDED,
                "new_status": target_status,
                "reason": cleaned_reason,
            },
            **request_meta,
        )

        company_id_str = str(locked_company.id)
        transaction.on_commit(
            lambda: send_company_status_changed_email.delay(
                company_id_str,
                target_status,
                cleaned_reason,
            )
        )

    return locked_company
