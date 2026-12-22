"""Services de gouvernance d'entreprise : transfert de propriété (§5.5) et fermeture (§7.2)."""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.exceptions import (
    CompanyAlreadyClosedError,
    InternalAccessDeniedError,
    InternalResourceNotFoundError,
    InvalidOwnershipTransferError,
    TargetAlreadyOwnerError,
    TenantResourceNotFoundError,
)
from apps.companies.internal_permissions import verify_internal_access_post_lock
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
    CLOSEABLE_COMPANY_STATUSES,
    OPERATIONAL_COMPANY_STATUSES,
    verify_tenant_access_post_lock,
)
from apps.companies.services.team import (
    _lock_company_memberships_by_id_asc,
    _lock_users_by_id_asc,
)
from apps.users.models import MFAStatus, User, UserMFA

# Enregistré par apps.api_keys.apps.ApiKeysConfig.ready() pour préserver le DAG sans cycle (§10)
# (apps.api_keys -> apps.companies, JAMAIS apps.companies -> apps.api_keys).
CompanyAPIKeyRevoker = Callable[[Company, User, datetime], int]
_company_api_key_revoker: CompanyAPIKeyRevoker | None = None


def register_company_api_key_revoker(revoker: CompanyAPIKeyRevoker) -> None:
    """Enregistre le révocateur transactionnel de clés API appelé lors de close_company."""
    global _company_api_key_revoker
    _company_api_key_revoker = revoker


def _get_company_api_key_revoker() -> CompanyAPIKeyRevoker:
    """Retourne le révocateur de clés API enregistré ou échoue fermé s'il n'est pas câblé."""
    if _company_api_key_revoker is None:
        raise RuntimeError(
            "Company API key revoker is not registered; check apps.api_keys AppConfig.ready()."
        )
    return _company_api_key_revoker


@dataclass(frozen=True)
class OwnershipTransferResult:
    """Résultat validé de transfer_ownership (§5.5)."""

    company: Company
    new_owner_membership: Membership
    former_owner_membership: Membership
    target_session_invalidated: bool


@dataclass(frozen=True)
class CompanyClosureResult:
    """Résumé validé de close_company (§7.2)."""

    company: Company
    removed_memberships_count: int
    revoked_invitations_count: int
    revoked_api_keys_count: int


def _resolve_downgrade_role(
    company: Company,
    *,
    downgrade_role_id: uuid.UUID | None,
) -> Role:
    """Résout et valide le rôle post-transfert de l'ex-Owner (par défaut : Admin système)."""
    if downgrade_role_id is None:
        return Role.objects.get(company=company, scope=RBACScope.TENANT, code="admin")

    downgrade_role = Role.objects.filter(
        pk=downgrade_role_id,
        company=company,
        scope=RBACScope.TENANT,
    ).first()
    if downgrade_role is None or downgrade_role.code == "owner":
        raise InvalidOwnershipTransferError(
            "Le rôle de rétrogradation doit appartenir à l'entreprise et être différent d'Owner."
        )
    return downgrade_role


def transfer_ownership(
    *,
    company_id: uuid.UUID,
    actor_id: uuid.UUID,
    target_membership_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    downgrade_role_id: uuid.UUID | None = None,
    request_meta: dict[str, str | None],
) -> OwnershipTransferResult:
    """Transfère la propriété de façon atomique selon l'ordre de verrous et d'écritures §5.5."""
    target_meta = (
        Membership.objects.filter(pk=target_membership_id, company_id=company_id)
        .values("id", "user_id")
        .first()
    )
    if target_meta is not None and target_meta["user_id"] == actor_id:
        raise InvalidOwnershipTransferError(
            "Vous ne pouvez pas vous transférer la propriété à vous-même."
        )

    user_ids = [actor_id]
    if target_meta is not None:
        user_ids.append(target_meta["user_id"])

    with transaction.atomic():
        # 1. Verrouiller Company.
        locked_company = Company.objects.select_for_update().get(pk=company_id)
        # 2. Verrouiller les Users [actor, target] triés par id croissant.
        locked_users = _lock_users_by_id_asc(user_ids)
        locked_actor = locked_users[actor_id]

        # 3. Revalidation post-verrou sur l'acteur (session, MFA, RBAC Owner, sandbox/active).
        actor_membership_unlocked, _ = verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="company.transfer_ownership",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )

        # 4. Verrouiller les Memberships [actor_membership, target_membership] par id croissant.
        locked_memberships = _lock_company_memberships_by_id_asc(
            locked_company,
            [actor_membership_unlocked.id, target_membership_id],
        )
        actor_membership = locked_memberships[actor_membership_unlocked.id]
        target_membership = locked_memberships.get(target_membership_id)
        if target_membership is None:
            raise TenantResourceNotFoundError("Membre cible introuvable dans cette entreprise.")
        if target_membership.user_id == locked_actor.id:
            raise InvalidOwnershipTransferError(
                "Vous ne pouvez pas vous transférer la propriété à vous-même."
            )

        target_user = locked_users.get(target_membership.user_id) or (
            User.objects.select_for_update().get(pk=target_membership.user_id)
        )
        if not target_user.is_active or not target_user.is_email_verified:
            raise InvalidOwnershipTransferError(
                "Le destinataire doit posséder un compte actif avec un email vérifié."
            )

        # 5. Revalider les statuts, les rôles et downgrade_role après verrouillage.
        if (
            actor_membership.status != MembershipStatus.ACTIVE
            or actor_membership.role.code != "owner"
        ):
            raise InvalidOwnershipTransferError(
                "Seul un Owner actif peut transférer la propriété de l'entreprise."
            )
        if target_membership.status != MembershipStatus.ACTIVE:
            raise InvalidOwnershipTransferError("Le membre destinataire doit être actif.")
        if target_membership.role.code == "owner":
            raise TargetAlreadyOwnerError()

        owner_role = Role.objects.get(
            company=locked_company,
            scope=RBACScope.TENANT,
            code="owner",
        )
        downgrade_role = _resolve_downgrade_role(
            locked_company,
            downgrade_role_id=downgrade_role_id,
        )

        # 6. Écritures ordonnées (§5.5 — jamais 0 Owner à une instruction intermédiaire).
        # Étape A : promouvoir d'abord la cible en Owner.
        target_membership.role = owner_role
        target_membership.save(update_fields=["role", "updated_at"])

        # Étape B : rétrograder l'ex-Owner vers downgrade_role (Admin par défaut).
        actor_membership.role = downgrade_role
        actor_membership.save(update_fields=["role", "updated_at"])

        # Étape C : faire tourner session_nonce de la cible si son MFA n'est pas activé (§3.5).
        target_session_invalidated = False
        if not UserMFA.objects.filter(user=target_user, status=MFAStatus.ENABLED).exists():
            target_user.session_nonce = uuid.uuid4()
            target_user.save(update_fields=["session_nonce"])
            target_session_invalidated = True

        # Étape D : enregistrer une entrée immuable dans AuditLog.
        record_audit_event(
            action=AuditAction.COMPANY_OWNERSHIP_TRANSFERRED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="membership",
            target=target_membership,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "former_owner_user_id": str(locked_actor.id),
                "new_owner_user_id": str(target_user.id),
                "downgrade_role_id": str(downgrade_role.id),
                "downgrade_role_code": downgrade_role.code or "custom",
                "target_session_invalidated": target_session_invalidated,
            },
            **request_meta,
        )

    return OwnershipTransferResult(
        company=locked_company,
        new_owner_membership=target_membership,
        former_owner_membership=actor_membership,
        target_session_invalidated=target_session_invalidated,
    )


def _authorize_company_closure_post_lock(
    *,
    locked_company: Company,
    locked_actor: User,
    session_hash: str | None,
    session_mfa_verified_at: object,
    actor_scope: str,
) -> None:
    """Valide les droits de fermeture Owner (tenant) ou internal_super_admin post-verrou."""
    if actor_scope == RBACScope.INTERNAL:
        assignment, _ = verify_internal_access_post_lock(
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="internal.companies.manage_status",
        )
        if assignment.role.code != "internal_super_admin":
            raise InternalAccessDeniedError()
        if locked_company.status == CompanyStatus.CLOSED:
            raise CompanyAlreadyClosedError()
        return

    verify_tenant_access_post_lock(
        company=locked_company,
        actor=locked_actor,
        session_hash=session_hash,
        session_mfa_verified_at=session_mfa_verified_at,
        required_permission="company.close",
        allowed_statuses=CLOSEABLE_COMPANY_STATUSES,
    )


def close_company(
    *,
    company_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
    api_key_revoker: CompanyAPIKeyRevoker | None = None,
    actor_scope: str = RBACScope.TENANT,
) -> CompanyClosureResult:
    """Ferme définitivement une entreprise en retirant membres, invitations et clés API (§7.2)."""
    current_time = now or timezone.now()
    revoker = api_key_revoker or _get_company_api_key_revoker()

    with transaction.atomic():
        # Ordre canonique §3.7 : Company -> User -> post-verrou -> APIKey -> Membership/Invite.
        locked_company = Company.objects.select_for_update().filter(pk=company_id).first()
        if locked_company is None:
            if actor_scope == RBACScope.INTERNAL:
                raise InternalResourceNotFoundError("Entreprise introuvable.")
            raise TenantResourceNotFoundError("Entreprise introuvable.")

        locked_actor = User.objects.select_for_update().get(pk=actor_id)
        _authorize_company_closure_post_lock(
            locked_company=locked_company,
            locked_actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            actor_scope=actor_scope,
        )

        # 1. Révoquer toutes les clés API actives (verrouille APIKey par id croissant).
        revoked_api_keys_count = revoker(locked_company, locked_actor, current_time)

        # 2. Passer toutes les adhésions actives ou suspendues en removed (company_closed).
        memberships = list(
            Membership.objects.select_for_update()
            .filter(
                company=locked_company,
                status__in=(MembershipStatus.ACTIVE, MembershipStatus.SUSPENDED),
            )
            .order_by("id")
        )
        for membership in memberships:
            membership.status = MembershipStatus.REMOVED
            membership.removed_at = current_time
            membership.removal_reason = "company_closed"
            membership.save(
                update_fields=["status", "removed_at", "removal_reason", "updated_at"]
            )

        # 3. Révoquer toutes les invitations en attente.
        invitations = list(
            Invitation.objects.select_for_update()
            .filter(company=locked_company, status=InvitationStatus.PENDING)
            .order_by("id")
        )
        for invitation in invitations:
            invitation.status = InvitationStatus.REVOKED
            invitation.save(update_fields=["status", "updated_at"])

        # 4. Marquer l'entreprise comme définitivement fermée.
        locked_company.status = CompanyStatus.CLOSED
        locked_company.closed_at = current_time
        locked_company.closed_by = locked_actor
        locked_company.save(update_fields=["status", "closed_at", "closed_by", "updated_at"])

        # 5. Enregistrer une entrée immuable dans AuditLog.
        record_audit_event(
            action=AuditAction.COMPANY_CLOSED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="company",
            target=locked_company,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "actor_scope": actor_scope,
                "removed_memberships_count": len(memberships),
                "revoked_invitations_count": len(invitations),
                "revoked_api_keys_count": revoked_api_keys_count,
            },
            **request_meta,
        )

    return CompanyClosureResult(
        company=locked_company,
        removed_memberships_count=len(memberships),
        revoked_invitations_count=len(invitations),
        revoked_api_keys_count=revoked_api_keys_count,
    )
