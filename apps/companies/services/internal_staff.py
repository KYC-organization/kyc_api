"""Internal staff RBAC lifecycle services with canonical §3.7 locking and §5.3 invariants."""

import uuid
from datetime import datetime

from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.exceptions import (
    InternalResourceNotFoundError,
    InternalRoleConflictError,
    LastInternalSuperAdminError,
    RoleEscalationError,
    SelfInternalRoleMutationError,
)
from apps.companies.internal_permissions import (
    get_internal_role_permission_codes,
    verify_internal_access_post_lock,
)
from apps.companies.models import (
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    RBACScope,
    Role,
)
from apps.users.models import User

INTERNAL_SUPER_ADMIN_CODE = "internal_super_admin"


def _assert_not_self_mutation(actor_id: uuid.UUID, target_id: uuid.UUID) -> None:
    """Forbid an internal staff member from mutating their own role assignment (§5.3)."""
    if actor_id == target_id:
        raise SelfInternalRoleMutationError()


def _lock_super_admin_role() -> Role:
    """Lock the singleton internal_super_admin Role row first in §3.7 canonical order."""
    role = (
        Role.objects.select_for_update()
        .filter(
            code=INTERNAL_SUPER_ADMIN_CODE,
            scope=RBACScope.INTERNAL,
            company__isnull=True,
        )
        .first()
    )
    if role is None:
        raise InternalResourceNotFoundError("Rôle interne internal_super_admin introuvable.")
    return role


def _resolve_internal_role(
    *,
    role_code: str | None = None,
    role_id: uuid.UUID | None = None,
) -> Role:
    """Fetch a seeded internal Role by code or UUID, rejecting tenant/nonexistent roles."""
    queryset = Role.objects.filter(scope=RBACScope.INTERNAL, company__isnull=True)
    if role_id is not None:
        role = queryset.filter(pk=role_id).first()
    elif role_code:
        role = queryset.filter(code=role_code.strip()).first()
    else:
        role = None
    if role is None:
        raise InternalResourceNotFoundError("Rôle interne introuvable.")
    return role


def _lock_users_in_order(actor_id: uuid.UUID, target_id: uuid.UUID) -> tuple[User, User]:
    """Lock [actor, target] User rows sorted id ASC to prevent deadlocks (§3.7)."""
    ordered_ids = sorted({actor_id, target_id})
    locked = {
        user.id: user
        for user in User.objects.select_for_update()
        .filter(id__in=ordered_ids)
        .order_by("id")
    }
    actor = locked.get(actor_id)
    target = locked.get(target_id)
    if actor is None or target is None:
        raise InternalResourceNotFoundError("Utilisateur introuvable.")
    return actor, target


def _assert_non_escalation(role: Role, actor_permissions: frozenset[str]) -> None:
    """Ensure the actor holds every permission granted by the managed internal role (§5.3)."""
    target_permissions = get_internal_role_permission_codes(role)
    if not target_permissions.issubset(actor_permissions):
        raise RoleEscalationError()


def _assert_not_last_active_super_admin(
    super_admin_role: Role,
    *,
    excluding_assignment_id: uuid.UUID,
) -> None:
    """Lock active super admin assignments id ASC and ensure >= 1 other remains active (§5.3)."""
    other_active = list(
        InternalRoleAssignment.objects.select_for_update()
        .filter(
            role=super_admin_role,
            status=InternalRoleAssignmentStatus.ACTIVE,
        )
        .exclude(pk=excluding_assignment_id)
        .order_by("id")
    )
    if not other_active:
        raise LastInternalSuperAdminError()


def _sync_staff_flag_and_rotate_nonce(target_user: User) -> None:
    """Atomically synchronize User.is_internal_staff with active assignments and rotate nonce."""
    has_active = InternalRoleAssignment.objects.filter(
        user=target_user,
        status=InternalRoleAssignmentStatus.ACTIVE,
    ).exists()
    target_user.is_internal_staff = has_active
    target_user.session_nonce = uuid.uuid4()
    target_user.save(update_fields=["is_internal_staff", "session_nonce"])


def _lock_target_non_revoked_assignment(target_user: User) -> InternalRoleAssignment | None:
    """Lock the target user's single non-revoked InternalRoleAssignment in id ASC order."""
    return (
        InternalRoleAssignment.objects.select_for_update()
        .select_related("role")
        .filter(
            user=target_user,
            status__in=(
                InternalRoleAssignmentStatus.ACTIVE,
                InternalRoleAssignmentStatus.SUSPENDED,
            ),
        )
        .order_by("id")
        .first()
    )


def assign_internal_role(
    *,
    actor_id: uuid.UUID,
    target_user_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    role_code: str | None = None,
    role_id: uuid.UUID | None = None,
) -> InternalRoleAssignment:
    """Assign an internal role to an eligible user, syncing is_internal_staff & nonce (§5.3)."""
    _assert_not_self_mutation(actor_id, target_user_id)
    role_preview = _resolve_internal_role(role_code=role_code, role_id=role_id)

    with transaction.atomic():
        if role_preview.code == INTERNAL_SUPER_ADMIN_CODE:
            target_role = _lock_super_admin_role()
        else:
            target_role = _resolve_internal_role(role_id=role_preview.id)

        locked_actor, locked_target = _lock_users_in_order(actor_id, target_user_id)
        _, actor_permissions = verify_internal_access_post_lock(
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="internal.staff.manage",
        )
        _assert_non_escalation(target_role, actor_permissions)

        if not locked_target.is_active or not locked_target.is_email_verified:
            raise InternalRoleConflictError(
                "L'utilisateur cible doit être actif avec une adresse email vérifiée."
            )

        existing = _lock_target_non_revoked_assignment(locked_target)
        if existing is not None:
            raise InternalRoleConflictError(
                "Cet utilisateur possède déjà une affectation interne active ou suspendue."
            )

        assignment = InternalRoleAssignment.objects.create(
            user=locked_target,
            role=target_role,
            status=InternalRoleAssignmentStatus.ACTIVE,
            assigned_by=locked_actor,
        )
        _sync_staff_flag_and_rotate_nonce(locked_target)

        record_audit_event(
            action=AuditAction.INTERNAL_ROLE_ASSIGNED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            target_type="internal_role_assignment",
            target=assignment,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "target_user_id": str(locked_target.id),
                "role_code": target_role.code,
            },
            **request_meta,
        )

    return assignment


def change_internal_role(
    *,
    actor_id: uuid.UUID,
    target_user_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    new_role_code: str | None = None,
    new_role_id: uuid.UUID | None = None,
    now: datetime | None = None,
) -> InternalRoleAssignment:
    """Revoke current active internal assignment and issue a new active assignment (§5.3)."""
    _assert_not_self_mutation(actor_id, target_user_id)
    new_role_preview = _resolve_internal_role(role_code=new_role_code, role_id=new_role_id)
    current_time = now or timezone.now()

    with transaction.atomic():
        # Lock internal_super_admin Role first to serialize last-super-admin transitions (§3.7).
        super_admin_role = _lock_super_admin_role()
        new_role = (
            super_admin_role
            if new_role_preview.id == super_admin_role.id
            else _resolve_internal_role(role_id=new_role_preview.id)
        )

        locked_actor, locked_target = _lock_users_in_order(actor_id, target_user_id)
        _, actor_permissions = verify_internal_access_post_lock(
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="internal.staff.manage",
        )

        current_assignment = _lock_target_non_revoked_assignment(locked_target)
        if (
            current_assignment is None
            or current_assignment.status != InternalRoleAssignmentStatus.ACTIVE
        ):
            raise InternalRoleConflictError(
                "L'utilisateur cible ne possède pas d'affectation interne active."
            )
        if current_assignment.role_id == new_role.id:
            raise InternalRoleConflictError(
                "Le nouveau rôle interne doit être différent du rôle actuel."
            )

        _assert_non_escalation(current_assignment.role, actor_permissions)
        _assert_non_escalation(new_role, actor_permissions)

        if current_assignment.role_id == super_admin_role.id:
            _assert_not_last_active_super_admin(
                super_admin_role,
                excluding_assignment_id=current_assignment.id,
            )

        previous_role_code = current_assignment.role.code
        # Revoke old assignment BEFORE inserting new one (uq_non_revoked_internal_role_per_user).
        current_assignment.status = InternalRoleAssignmentStatus.REVOKED
        current_assignment.revoked_at = current_time
        current_assignment.revoked_by = locked_actor
        current_assignment.save(update_fields=["status", "revoked_at", "revoked_by", "updated_at"])

        new_assignment = InternalRoleAssignment.objects.create(
            user=locked_target,
            role=new_role,
            status=InternalRoleAssignmentStatus.ACTIVE,
            assigned_by=locked_actor,
        )
        _sync_staff_flag_and_rotate_nonce(locked_target)

        record_audit_event(
            action=AuditAction.INTERNAL_ROLE_CHANGED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            target_type="internal_role_assignment",
            target=new_assignment,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "target_user_id": str(locked_target.id),
                "previous_assignment_id": str(current_assignment.id),
                "previous_role_code": previous_role_code,
                "new_role_code": new_role.code,
            },
            **request_meta,
        )

    return new_assignment


def suspend_internal_role(
    *,
    actor_id: uuid.UUID,
    target_user_id: uuid.UUID,
    reason: str,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> InternalRoleAssignment:
    """Suspend an active internal role assignment, clearing is_internal_staff & nonce (§5.3)."""
    _assert_not_self_mutation(actor_id, target_user_id)
    cleaned_reason = reason.strip()
    if not cleaned_reason:
        raise InternalRoleConflictError("Un motif de suspension est obligatoire.")
    current_time = now or timezone.now()

    with transaction.atomic():
        super_admin_role = _lock_super_admin_role()
        locked_actor, locked_target = _lock_users_in_order(actor_id, target_user_id)
        _, actor_permissions = verify_internal_access_post_lock(
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="internal.staff.manage",
        )

        assignment = _lock_target_non_revoked_assignment(locked_target)
        if assignment is None or assignment.status != InternalRoleAssignmentStatus.ACTIVE:
            raise InternalRoleConflictError(
                "L'utilisateur cible ne possède pas d'affectation interne active à suspendre."
            )
        _assert_non_escalation(assignment.role, actor_permissions)

        if assignment.role_id == super_admin_role.id:
            _assert_not_last_active_super_admin(
                super_admin_role,
                excluding_assignment_id=assignment.id,
            )

        assignment.status = InternalRoleAssignmentStatus.SUSPENDED
        assignment.suspended_at = current_time
        assignment.suspended_by = locked_actor
        assignment.save(update_fields=["status", "suspended_at", "suspended_by", "updated_at"])
        _sync_staff_flag_and_rotate_nonce(locked_target)

        record_audit_event(
            action=AuditAction.INTERNAL_ROLE_SUSPENDED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            target_type="internal_role_assignment",
            target=assignment,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "target_user_id": str(locked_target.id),
                "role_code": assignment.role.code,
                "reason": cleaned_reason,
            },
            **request_meta,
        )

    return assignment


def reactivate_internal_role(
    *,
    actor_id: uuid.UUID,
    target_user_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
) -> InternalRoleAssignment:
    """Reactivate a suspended internal role assignment and rotate target session_nonce (§5.3)."""
    _assert_not_self_mutation(actor_id, target_user_id)

    with transaction.atomic():
        _lock_super_admin_role()
        locked_actor, locked_target = _lock_users_in_order(actor_id, target_user_id)
        _, actor_permissions = verify_internal_access_post_lock(
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="internal.staff.manage",
        )

        if not locked_target.is_active:
            raise InternalRoleConflictError("Impossible de réactiver un compte désactivé.")

        assignment = _lock_target_non_revoked_assignment(locked_target)
        if assignment is None or assignment.status != InternalRoleAssignmentStatus.SUSPENDED:
            raise InternalRoleConflictError(
                "L'utilisateur cible ne possède pas d'affectation interne suspendue."
            )
        _assert_non_escalation(assignment.role, actor_permissions)

        assignment.status = InternalRoleAssignmentStatus.ACTIVE
        assignment.suspended_at = None
        assignment.suspended_by = None
        assignment.save(update_fields=["status", "suspended_at", "suspended_by", "updated_at"])
        _sync_staff_flag_and_rotate_nonce(locked_target)

        record_audit_event(
            action=AuditAction.INTERNAL_ROLE_REACTIVATED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            target_type="internal_role_assignment",
            target=assignment,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "target_user_id": str(locked_target.id),
                "role_code": assignment.role.code,
            },
            **request_meta,
        )

    return assignment


def revoke_internal_role(
    *,
    actor_id: uuid.UUID,
    target_user_id: uuid.UUID,
    reason: str,
    session_hash: str | None,
    session_mfa_verified_at: object,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> InternalRoleAssignment:
    """Permanently revoke an active or suspended internal role assignment (§5.3)."""
    _assert_not_self_mutation(actor_id, target_user_id)
    cleaned_reason = reason.strip()
    if not cleaned_reason:
        raise InternalRoleConflictError("Un motif de révocation est obligatoire.")
    current_time = now or timezone.now()

    with transaction.atomic():
        super_admin_role = _lock_super_admin_role()
        locked_actor, locked_target = _lock_users_in_order(actor_id, target_user_id)
        _, actor_permissions = verify_internal_access_post_lock(
            actor=locked_actor,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission="internal.staff.manage",
        )

        assignment = _lock_target_non_revoked_assignment(locked_target)
        if assignment is None:
            raise InternalRoleConflictError(
                "L'utilisateur cible ne possède aucune affectation interne à révoquer."
            )
        _assert_non_escalation(assignment.role, actor_permissions)

        if (
            assignment.status == InternalRoleAssignmentStatus.ACTIVE
            and assignment.role_id == super_admin_role.id
        ):
            _assert_not_last_active_super_admin(
                super_admin_role,
                excluding_assignment_id=assignment.id,
            )

        previous_status = assignment.status
        assignment.status = InternalRoleAssignmentStatus.REVOKED
        assignment.revoked_at = current_time
        assignment.revoked_by = locked_actor
        assignment.save(update_fields=["status", "revoked_at", "revoked_by", "updated_at"])
        _sync_staff_flag_and_rotate_nonce(locked_target)

        record_audit_event(
            action=AuditAction.INTERNAL_ROLE_REVOKED,
            actor_type=AuditActorType.USER,
            actor_user=locked_actor,
            target_type="internal_role_assignment",
            target=assignment,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "target_user_id": str(locked_target.id),
                "role_code": assignment.role.code,
                "previous_status": previous_status,
                "reason": cleaned_reason,
            },
            **request_meta,
        )

    return assignment
