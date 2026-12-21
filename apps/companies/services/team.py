"""Services de gestion d'équipe tenant et de rôles personnalisés avec non-escalade (§5.2)."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.exceptions import (
    CompanyError,
    LastOwnerProtectedError,
    MemberAlreadyRemovedError,
    ProtectedRoleError,
    RoleEscalationError,
    RoleInUseError,
    RoleNameConflictError,
    TenantResourceNotFoundError,
)
from apps.companies.models import (
    Company,
    Invitation,
    Membership,
    MembershipStatus,
    PlatformPermission,
    RBACScope,
    Role,
    RolePermission,
)
from apps.companies.permissions import (
    OPERATIONAL_COMPANY_STATUSES,
    get_role_permission_codes,
    verify_tenant_access_post_lock,
)
from apps.companies.services.invitations import (
    PRIVILEGED_TENANT_ROLE_CODES,
    assert_actor_can_assign_role,
)
from apps.users.models import MFAStatus, User, UserMFA


@dataclass(frozen=True)
class MemberRoleChangeResult:
    """Résultat du changement de rôle tenant d'un membre, incluant l'invalidation de session."""

    membership: Membership
    target_session_invalidated: bool


def _lock_users_by_id_asc(user_ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, User]:
    """Verrouille les lignes User distinctes par UUID croissant (règle anti-deadlock §3.7)."""
    ordered_ids = sorted(set(user_ids))
    users = list(User.objects.select_for_update().filter(pk__in=ordered_ids).order_by("id"))
    return {user.id: user for user in users}


def _lock_company_memberships_by_id_asc(
    company: Company,
    membership_ids: Sequence[uuid.UUID],
) -> dict[uuid.UUID, Membership]:
    """Verrouille les lignes Membership distinctes par UUID croissant selon §3.7."""
    ordered_ids = sorted(set(membership_ids))
    rows = list(
        Membership.objects.select_for_update()
        .select_related("role", "user")
        .filter(company=company, pk__in=ordered_ids)
        .order_by("id")
    )
    return {row.id: row for row in rows}


def _assert_actor_can_manage_target_membership(
    *,
    actor_membership: Membership,
    actor_permissions: frozenset[str],
    target_membership: Membership,
) -> None:
    """Applique la hiérarchie Admin/Owner et la non-escalade sur les mutations de membre."""
    if actor_membership.role.code != "owner":
        if target_membership.id == actor_membership.id:
            raise RoleEscalationError("Un Admin ne peut pas modifier ou retirer son propre rôle.")
        if target_membership.role.code in PRIVILEGED_TENANT_ROLE_CODES:
            raise RoleEscalationError(
                "Seul un Owner peut modifier ou retirer un Owner ou un Admin."
            )

    if (
        target_membership.role.code == "owner"
        and "members.manage_owners" not in actor_permissions
    ):
        raise RoleEscalationError("Seul un Owner peut gérer un autre Owner.")
    if (
        target_membership.role.code == "admin"
        and "members.assign_admin" not in actor_permissions
    ):
        raise RoleEscalationError("Seul un Owner peut gérer un Admin.")

    target_permissions = get_role_permission_codes(target_membership.role)
    if not target_permissions.issubset(actor_permissions):
        raise RoleEscalationError(
            "Vous ne pouvez pas modifier un membre détenant des permissions supérieures aux vôtres."
        )


def _assert_not_last_active_owner(company: Company, target_membership: Membership) -> None:
    """Vérifie que l'entreprise conserve au moins un autre Owner actif (§5.5)."""
    if target_membership.role.code != "owner":
        return
    other_owners_exist = (
        Membership.objects.select_for_update()
        .filter(
            company=company,
            status=MembershipStatus.ACTIVE,
            role__code="owner",
        )
        .exclude(pk=target_membership.pk)
        .exists()
    )
    if not other_owners_exist:
        raise LastOwnerProtectedError()


def change_member_role(
    *,
    company_id: uuid.UUID,
    membership_id: uuid.UUID,
    new_role_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
) -> MemberRoleChangeResult:
    """Change le rôle d'un membre actif (non-escalade, dernier Owner et règles MFA)."""
    target_meta = (
        Membership.objects.filter(pk=membership_id, company_id=company_id)
        .values("id", "user_id")
        .first()
    )
    user_ids = [actor_id]
    if target_meta is not None:
        user_ids.append(target_meta["user_id"])

    with transaction.atomic():
        locked_company = Company.objects.select_for_update().get(pk=company_id)
        locked_users = _lock_users_by_id_asc(user_ids)
        locked_actor = locked_users[actor_id]
        actor_membership, actor_permissions = verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="members.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )

        locked_memberships = _lock_company_memberships_by_id_asc(
            locked_company,
            [actor_membership.id, membership_id],
        )
        actor_membership = locked_memberships[actor_membership.id]
        target_membership = locked_memberships.get(membership_id)
        if target_membership is None:
            raise TenantResourceNotFoundError("Membre introuvable dans cette entreprise.")
        if target_membership.status != MembershipStatus.ACTIVE:
            raise MemberAlreadyRemovedError(
                "Impossible de modifier le rôle d'un membre non actif."
            )

        new_role = Role.objects.filter(
            pk=new_role_id,
            company=locked_company,
            scope=RBACScope.TENANT,
        ).first()
        if new_role is None:
            raise TenantResourceNotFoundError("Rôle cible introuvable dans cette entreprise.")

        _assert_actor_can_manage_target_membership(
            actor_membership=actor_membership,
            actor_permissions=actor_permissions,
            target_membership=target_membership,
        )
        assert_actor_can_assign_role(
            actor_permissions=actor_permissions,
            target_role=new_role,
        )
        if target_membership.role.code == "owner" and new_role.code != "owner":
            _assert_not_last_active_owner(locked_company, target_membership)

        old_role = target_membership.role
        target_membership.role = new_role
        target_membership.save(update_fields=["role", "updated_at"])

        target_user = locked_users.get(target_membership.user_id) or (
            User.objects.select_for_update().get(pk=target_membership.user_id)
        )
        target_session_invalidated = False
        if new_role.code in PRIVILEGED_TENANT_ROLE_CODES:
            has_enabled_mfa = UserMFA.objects.filter(
                user=target_user,
                status=MFAStatus.ENABLED,
            ).exists()
            if not has_enabled_mfa:
                target_user.session_nonce = uuid.uuid4()
                target_user.save(update_fields=["session_nonce"])
                target_session_invalidated = True

        record_audit_event(
            action=AuditAction.MEMBERSHIP_ROLE_CHANGED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="membership",
            target=target_membership,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "target_user_id": str(target_user.id),
                "old_role_id": str(old_role.id),
                "old_role_code": old_role.code or "custom",
                "new_role_id": str(new_role.id),
                "new_role_code": new_role.code or "custom",
                "target_session_invalidated": target_session_invalidated,
            },
            **request_meta,
        )

    return MemberRoleChangeResult(
        membership=target_membership,
        target_session_invalidated=target_session_invalidated,
    )


def remove_member(
    *,
    company_id: uuid.UUID,
    membership_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    reason: str = "",
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> Membership:
    """Retire un membre de l'entreprise en protégeant le dernier Owner actif et la hiérarchie."""
    current_time = now or timezone.now()
    target_meta = (
        Membership.objects.filter(pk=membership_id, company_id=company_id)
        .values("id", "user_id")
        .first()
    )
    user_ids = [actor_id]
    if target_meta is not None:
        user_ids.append(target_meta["user_id"])

    with transaction.atomic():
        locked_company = Company.objects.select_for_update().get(pk=company_id)
        locked_users = _lock_users_by_id_asc(user_ids)
        locked_actor = locked_users[actor_id]
        actor_membership, actor_permissions = verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="members.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )

        locked_memberships = _lock_company_memberships_by_id_asc(
            locked_company,
            [actor_membership.id, membership_id],
        )
        actor_membership = locked_memberships[actor_membership.id]
        target_membership = locked_memberships.get(membership_id)
        if target_membership is None:
            raise TenantResourceNotFoundError("Membre introuvable dans cette entreprise.")
        if target_membership.status == MembershipStatus.REMOVED:
            raise MemberAlreadyRemovedError()

        _assert_actor_can_manage_target_membership(
            actor_membership=actor_membership,
            actor_permissions=actor_permissions,
            target_membership=target_membership,
        )
        _assert_not_last_active_owner(locked_company, target_membership)

        target_membership.status = MembershipStatus.REMOVED
        target_membership.removed_at = current_time
        target_membership.removal_reason = (reason.strip() or "removed_by_admin")[:64]
        target_membership.save(
            update_fields=["status", "removed_at", "removal_reason", "updated_at"]
        )

        record_audit_event(
            action=AuditAction.MEMBERSHIP_REMOVED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="membership",
            target=target_membership,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "target_user_id": str(target_membership.user_id),
                "role_id": str(target_membership.role_id),
                "role_code": target_membership.role.code or "custom",
                "removal_reason": target_membership.removal_reason,
            },
            **request_meta,
        )
        return target_membership


def _resolve_custom_role_permissions(
    permission_codes: Sequence[str],
    *,
    actor_permissions: frozenset[str],
) -> list[PlatformPermission]:
    """Valide des permissions non vides de rôle personnalisé sous non-escalade stricte (§5.2)."""
    cleaned_codes = sorted({code.strip() for code in permission_codes if isinstance(code, str)})
    if not cleaned_codes:
        raise CompanyError(
            "Au moins une permission tenant active est requise.",
            code="EMPTY_ROLE_PERMISSIONS",
            status_code=400,
        )

    permissions = list(
        PlatformPermission.objects.filter(code__in=cleaned_codes).order_by("code")
    )
    if len(permissions) != len(cleaned_codes):
        found = {perm.code for perm in permissions}
        missing = [code for code in cleaned_codes if code not in found]
        raise CompanyError(
            f"Permissions inconnues : {', '.join(missing)}.",
            code="INVALID_ROLE_PERMISSIONS",
            status_code=400,
        )

    for perm in permissions:
        if perm.scope != RBACScope.TENANT or not perm.is_active:
            raise RoleEscalationError(
                f"La permission '{perm.code}' n'est pas une permission tenant active."
            )
        if perm.is_owner_exclusive:
            raise RoleEscalationError(
                f"La permission exclusive Owner '{perm.code}' est interdite sur un rôle custom."
            )
        if perm.code not in actor_permissions:
            raise RoleEscalationError(
                f"Vous ne détenez pas la permission '{perm.code}'."
            )
    return permissions


def create_custom_role(
    *,
    company_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    name: str,
    description: str,
    permission_codes: Sequence[str],
    request_meta: dict[str, str | None],
) -> Role:
    """Crée un rôle tenant personnalisé en sandbox/active sous non-escalade stricte (§5.2)."""
    clean_name = name.strip()
    if not clean_name:
        raise CompanyError(
            "Le nom du rôle ne peut pas être vide.",
            code="INVALID_ROLE_NAME",
            status_code=400,
        )

    with transaction.atomic():
        locked_company = Company.objects.select_for_update().get(pk=company_id)
        locked_actor = User.objects.select_for_update().get(pk=actor_id)
        _, actor_permissions = verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="roles.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )
        permissions = _resolve_custom_role_permissions(
            permission_codes,
            actor_permissions=actor_permissions,
        )
        if Role.objects.filter(company=locked_company, name__iexact=clean_name).exists():
            raise RoleNameConflictError()

        role = Role.objects.create(
            company=locked_company,
            scope=RBACScope.TENANT,
            code=None,
            name=clean_name,
            description=description.strip(),
            is_system=False,
            is_protected=False,
            created_by=locked_actor,
        )
        RolePermission.objects.bulk_create(
            [
                RolePermission(role=role, permission=perm, scope=RBACScope.TENANT)
                for perm in permissions
            ]
        )
        record_audit_event(
            action=AuditAction.ROLE_CREATED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="role",
            target=role,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "role_name": role.name,
                "permissions": [perm.code for perm in permissions],
            },
            **request_meta,
        )
        return role


def update_custom_role(
    *,
    company_id: uuid.UUID,
    role_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    name: str | None,
    description: str | None,
    permission_codes: Sequence[str] | None,
    request_meta: dict[str, str | None],
) -> Role:
    """Met à jour un rôle personnalisé non protégé sous non-escalade stricte (§5.2)."""
    with transaction.atomic():
        locked_company = Company.objects.select_for_update().get(pk=company_id)
        locked_actor = User.objects.select_for_update().get(pk=actor_id)
        actor_membership, actor_permissions = verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="roles.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )

        role = (
            Role.objects.select_for_update()
            .filter(pk=role_id, company=locked_company, scope=RBACScope.TENANT)
            .first()
        )
        if role is None:
            raise TenantResourceNotFoundError("Rôle introuvable dans cette entreprise.")
        if role.is_protected or role.is_system:
            raise ProtectedRoleError()
        if actor_membership.role_id == role.id:
            raise RoleEscalationError("Vous ne pouvez pas modifier votre propre rôle.")

        existing_role_perms = get_role_permission_codes(role)
        if not existing_role_perms.issubset(actor_permissions):
            raise RoleEscalationError(
                "Vous ne pouvez pas modifier un rôle contenant des permissions "
                "que vous ne détenez pas."
            )

        update_fields: list[str] = ["updated_at"]
        if name is not None:
            clean_name = name.strip()
            if not clean_name:
                raise CompanyError(
                    "Le nom du rôle ne peut pas être vide.",
                    code="INVALID_ROLE_NAME",
                    status_code=400,
                )
            duplicate = (
                Role.objects.filter(company=locked_company, name__iexact=clean_name)
                .exclude(pk=role.pk)
                .exists()
            )
            if duplicate:
                raise RoleNameConflictError()
            role.name = clean_name
            update_fields.append("name")

        if description is not None:
            role.description = description.strip()
            update_fields.append("description")

        new_perm_codes: list[str] | None = None
        if permission_codes is not None:
            permissions = _resolve_custom_role_permissions(
                permission_codes,
                actor_permissions=actor_permissions,
            )
            RolePermission.objects.filter(role=role).delete()
            RolePermission.objects.bulk_create(
                [
                    RolePermission(role=role, permission=perm, scope=RBACScope.TENANT)
                    for perm in permissions
                ]
            )
            new_perm_codes = [perm.code for perm in permissions]

        role.save(update_fields=update_fields)
        record_audit_event(
            action=AuditAction.ROLE_UPDATED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="role",
            target=role,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "role_name": role.name,
                "permissions": new_perm_codes
                if new_perm_codes is not None
                else sorted(existing_role_perms),
            },
            **request_meta,
        )
        return role


def delete_custom_role(
    *,
    company_id: uuid.UUID,
    role_id: uuid.UUID,
    actor_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
) -> None:
    """Supprime un rôle personnalisé inutilisé (rôles protégés ou assignés refusés)."""
    with transaction.atomic():
        locked_company = Company.objects.select_for_update().get(pk=company_id)
        locked_actor = User.objects.select_for_update().get(pk=actor_id)
        actor_membership, actor_permissions = verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="roles.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )

        role = (
            Role.objects.select_for_update()
            .filter(pk=role_id, company=locked_company, scope=RBACScope.TENANT)
            .first()
        )
        if role is None:
            raise TenantResourceNotFoundError("Rôle introuvable dans cette entreprise.")
        if role.is_protected or role.is_system:
            raise ProtectedRoleError()
        if actor_membership.role_id == role.id:
            raise RoleEscalationError("Vous ne pouvez pas supprimer votre propre rôle.")

        existing_role_perms = get_role_permission_codes(role)
        if not existing_role_perms.issubset(actor_permissions):
            raise RoleEscalationError(
                "Vous ne pouvez pas supprimer un rôle contenant des permissions "
                "que vous ne détenez pas."
            )

        if (
            Membership.objects.filter(role=role).exists()
            or Invitation.objects.filter(role=role).exists()
        ):
            raise RoleInUseError()

        deleted_role_id = role.id
        deleted_role_name = role.name
        role.delete()

        record_audit_event(
            action=AuditAction.ROLE_DELETED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            company=locked_company,
            target_type="role",
            target=deleted_role_id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"role_name": deleted_role_name},
            **request_meta,
        )
