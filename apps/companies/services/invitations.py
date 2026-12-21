"""Services du cycle de vie des invitations d'équipe avec réactivation d'adhésion (§5.2)."""

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.exceptions import (
    CompanyClosedError,
    CompanyStatusForbiddenError,
    EmailNotVerifiedError,
    InvalidInvitationTokenError,
    InvitationConflictError,
    InvitationEmailMismatchError,
    MemberAlreadyExistsError,
    OnboardingSessionInvalidError,
    RoleEscalationError,
    TenantResourceNotFoundError,
)
from apps.companies.models import (
    Company,
    CompanyStatus,
    Invitation,
    InvitationStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
)
from apps.companies.permissions import (
    OPERATIONAL_COMPANY_STATUSES,
    get_role_permission_codes,
    verify_tenant_access_post_lock,
)
from apps.companies.tasks import send_company_invitation_email
from apps.users.models import MFAStatus, User, UserMFA, normalize_email_address
from apps.users.services.auth import hash_email_for_audit
from apps.users.services.sessions import is_session_hash_valid

INVITATION_TTL = timedelta(days=7)
INVITATION_TOKEN_BYTES = 32
PRIVILEGED_TENANT_ROLE_CODES: frozenset[str] = frozenset({"owner", "admin"})


@dataclass(frozen=True)
class InvitationAcceptanceResult:
    """Résultat de l'acceptation d'une invitation, incluant les drapeaux d'invalidation MFA."""

    membership: Membership
    reactivated: bool
    session_invalidated: bool
    mfa_enrollment_required: bool


def hash_invitation_token(raw_token: str) -> str:
    """Retourne l'empreinte hexadécimale SHA-256 persistée dans Invitation.token_hash."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _is_strict_int(value: object) -> bool:
    """Retourne True uniquement pour des horodatages entiers purs (hors booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def assert_actor_can_assign_role(
    *,
    actor_permissions: frozenset[str],
    target_role: Role,
) -> None:
    """Applique les règles §5.2 d'attribution Owner/Admin et de non-escalade sur target_role."""
    if target_role.code == "owner" and "members.manage_owners" not in actor_permissions:
        raise RoleEscalationError("Seul un Owner peut attribuer ou gérer le rôle Owner.")
    if target_role.code == "admin" and "members.assign_admin" not in actor_permissions:
        raise RoleEscalationError("Seul un Owner peut attribuer ou gérer le rôle Admin.")

    target_permissions = get_role_permission_codes(target_role)
    if not target_permissions.issubset(actor_permissions):
        raise RoleEscalationError(
            "Vous ne pouvez pas attribuer un rôle contenant des permissions "
            "que vous ne détenez pas."
        )


def create_invitation(
    *,
    company_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    email: str,
    role_id: uuid.UUID,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> Invitation:
    """Crée une invitation SHA-256 en sandbox/active et planifie l'envoi d'email via Celery."""
    current_time = now or timezone.now()
    normalized_email = normalize_email_address(email)

    with transaction.atomic():
        locked_company = Company.objects.select_for_update().get(pk=company_id)
        locked_actor = User.objects.select_for_update().get(pk=actor_id)
        _, actor_permissions = verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="members.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )

        target_role = Role.objects.filter(
            pk=role_id,
            company=locked_company,
            scope=RBACScope.TENANT,
        ).first()
        if target_role is None:
            raise TenantResourceNotFoundError("Rôle introuvable dans cette entreprise.")
        assert_actor_can_assign_role(
            actor_permissions=actor_permissions,
            target_role=target_role,
        )

        already_member = Membership.objects.filter(
            company=locked_company,
            user__email=normalized_email,
            status__in=(MembershipStatus.ACTIVE, MembershipStatus.SUSPENDED),
        ).exists()
        if already_member:
            raise MemberAlreadyExistsError()

        pending_invite = (
            Invitation.objects.select_for_update()
            .filter(
                company=locked_company,
                email=normalized_email,
                status=InvitationStatus.PENDING,
            )
            .first()
        )
        if pending_invite is not None:
            if pending_invite.expires_at > current_time:
                raise InvitationConflictError(
                    "Une invitation en attente existe déjà pour cette adresse email."
                )
            pending_invite.status = InvitationStatus.EXPIRED
            pending_invite.save(update_fields=["status", "updated_at"])

        raw_token = secrets.token_urlsafe(INVITATION_TOKEN_BYTES)
        invitation = Invitation.objects.create(
            company=locked_company,
            email=normalized_email,
            role=target_role,
            invited_by=locked_actor,
            token_hash=hash_invitation_token(raw_token),
            status=InvitationStatus.PENDING,
            expires_at=current_time + INVITATION_TTL,
        )
        record_audit_event(
            action=AuditAction.MEMBERSHIP_INVITED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="invitation",
            target=invitation,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "email_sha256": hash_email_for_audit(normalized_email),
                "role_id": str(target_role.id),
                "role_code": target_role.code or "custom",
            },
            **request_meta,
        )
        invitation_id_str = str(invitation.id)
        transaction.on_commit(
            lambda: send_company_invitation_email.delay(invitation_id_str, raw_token)
        )
        return invitation


def revoke_invitation(
    *,
    company_id: uuid.UUID,
    invitation_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
) -> Invitation:
    """Révoque une invitation en attente sous verrous canoniques Company -> User -> Invitation."""
    with transaction.atomic():
        locked_company = Company.objects.select_for_update().get(pk=company_id)
        locked_actor = User.objects.select_for_update().get(pk=actor_id)
        _, actor_permissions = verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="members.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )

        invitation = (
            Invitation.objects.select_for_update()
            .select_related("role")
            .filter(pk=invitation_id, company=locked_company)
            .first()
        )
        if invitation is None:
            raise TenantResourceNotFoundError("Invitation introuvable dans cette entreprise.")
        if invitation.status != InvitationStatus.PENDING:
            raise InvitationConflictError("Seule une invitation en attente peut être révoquée.")

        assert_actor_can_assign_role(
            actor_permissions=actor_permissions,
            target_role=invitation.role,
        )
        invitation.status = InvitationStatus.REVOKED
        invitation.save(update_fields=["status", "updated_at"])

        record_audit_event(
            action=AuditAction.MEMBERSHIP_INVITATION_REVOKED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="invitation",
            target=invitation,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "email_sha256": hash_email_for_audit(invitation.email),
                "role_id": str(invitation.role_id),
            },
            **request_meta,
        )
        return invitation


def accept_invitation(
    *,
    raw_token: str,
    user_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> InvitationAcceptanceResult:
    """Accepte une invitation en réactivant sur place une adhésion retirée éventuelle (§5.2)."""
    current_time = now or timezone.now()
    cleaned = raw_token.strip()
    if not cleaned:
        raise InvalidInvitationTokenError()

    token_hash = hash_invitation_token(cleaned)
    meta = (
        Invitation.objects.filter(token_hash=token_hash)
        .values("id", "company_id")
        .first()
    )
    if meta is None:
        raise InvalidInvitationTokenError()

    with transaction.atomic():
        locked_company = Company.objects.select_for_update().get(pk=meta["company_id"])
        locked_user = User.objects.select_for_update().get(pk=user_id)
        if not locked_user.is_active or not is_session_hash_valid(locked_user, session_hash):
            raise OnboardingSessionInvalidError()
        if not locked_user.is_email_verified:
            raise EmailNotVerifiedError(
                "Vous devez vérifier votre adresse email avant d'accepter une invitation."
            )

        if locked_company.status == CompanyStatus.CLOSED:
            raise CompanyClosedError()
        if locked_company.status not in OPERATIONAL_COMPANY_STATUSES:
            raise CompanyStatusForbiddenError(
                f"Impossible d'accepter une invitation lorsque l'entreprise est "
                f"'{locked_company.status}'.",
                code=f"COMPANY_{locked_company.status.upper()}",
            )

        existing_membership = (
            Membership.objects.select_for_update()
            .filter(user=locked_user, company=locked_company)
            .first()
        )
        invitation = (
            Invitation.objects.select_for_update()
            .select_related("role")
            .filter(pk=meta["id"], company=locked_company)
            .first()
        )
        if (
            invitation is None
            or invitation.status != InvitationStatus.PENDING
            or invitation.expires_at <= current_time
        ):
            raise InvalidInvitationTokenError()
        if locked_user.email != invitation.email:
            raise InvitationEmailMismatchError()

        if existing_membership is not None:
            if existing_membership.status != MembershipStatus.REMOVED:
                raise MemberAlreadyExistsError()
            existing_membership.role = invitation.role
            existing_membership.status = MembershipStatus.ACTIVE
            existing_membership.removed_at = None
            existing_membership.removal_reason = ""
            existing_membership.joined_at = current_time
            existing_membership.invited_by = invitation.invited_by
            existing_membership.save(
                update_fields=[
                    "role",
                    "status",
                    "removed_at",
                    "removal_reason",
                    "joined_at",
                    "invited_by",
                    "updated_at",
                ]
            )
            membership = existing_membership
            reactivated = True
            audit_action = AuditAction.MEMBERSHIP_REACTIVATED
        else:
            membership = Membership.objects.create(
                user=locked_user,
                company=locked_company,
                role=invitation.role,
                status=MembershipStatus.ACTIVE,
                joined_at=current_time,
                invited_by=invitation.invited_by,
            )
            reactivated = False
            audit_action = AuditAction.MEMBERSHIP_JOINED

        invitation.status = InvitationStatus.ACCEPTED
        invitation.accepted_at = current_time
        invitation.accepted_by = locked_user
        invitation.save(update_fields=["status", "accepted_at", "accepted_by", "updated_at"])

        session_invalidated = False
        mfa_enrollment_required = False
        if invitation.role.code in PRIVILEGED_TENANT_ROLE_CODES:
            has_enabled_mfa = UserMFA.objects.filter(
                user=locked_user,
                status=MFAStatus.ENABLED,
            ).exists()
            session_has_mfa = _is_strict_int(session_mfa_verified_at)
            if not (has_enabled_mfa and session_has_mfa):
                locked_user.session_nonce = uuid.uuid4()
                locked_user.save(update_fields=["session_nonce"])
                session_invalidated = True
                mfa_enrollment_required = not has_enabled_mfa

        record_audit_event(
            action=audit_action,
            actor_type=AuditActorType.USER,
            actor_user=locked_user,
            company=locked_company,
            target_type="membership",
            target=membership,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "invitation_id": str(invitation.id),
                "role_id": str(invitation.role_id),
                "role_code": invitation.role.code or "custom",
                "reactivated": reactivated,
                "session_invalidated": session_invalidated,
            },
            **request_meta,
        )

    return InvitationAcceptanceResult(
        membership=membership,
        reactivated=reactivated,
        session_invalidated=session_invalidated,
        mfa_enrollment_required=mfa_enrollment_required,
    )
