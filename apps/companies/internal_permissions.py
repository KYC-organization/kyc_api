"""DRF internal permission and post-lock RBAC/MFA/session verifier (§4, §5.3)."""

from typing import Any

from rest_framework.permissions import BasePermission
from rest_framework.request import Request

from apps.companies.exceptions import (
    InternalAccessDeniedError,
    OnboardingSessionInvalidError,
    TenantMFARequiredError,
)
from apps.companies.models import (
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    RBACScope,
    Role,
    RolePermission,
)
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.sessions import is_session_hash_valid


def _is_strict_int(value: object) -> bool:
    """Return True only for pure integer timestamps (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def get_internal_role_permission_codes(role: Role) -> frozenset[str]:
    """Query active internal PlatformPermission codes for a role directly from PostgreSQL."""
    return frozenset(
        RolePermission.objects.filter(
            role=role,
            scope=RBACScope.INTERNAL,
            permission__scope=RBACScope.INTERNAL,
            permission__is_active=True,
        ).values_list("permission__code", flat=True)
    )


def get_active_internal_assignment(user: User) -> InternalRoleAssignment | None:
    """Return the user's active InternalRoleAssignment only if is_internal_staff is consistent."""
    if not user.is_active or not user.is_internal_staff:
        return None
    return (
        InternalRoleAssignment.objects.select_related("role")
        .filter(
            user=user,
            status=InternalRoleAssignmentStatus.ACTIVE,
            role__scope=RBACScope.INTERNAL,
            role__company__isnull=True,
        )
        .first()
    )


def verify_internal_access_post_lock(
    *,
    actor: User,
    session_hash: str | None,
    session_mfa_verified_at: object,
    required_permission: str,
) -> tuple[InternalRoleAssignment, frozenset[str]]:
    """Revalidate session, active internal staff status, verified MFA, and internal RBAC (§5.3)."""
    if not actor.is_active or not is_session_hash_valid(actor, session_hash):
        raise OnboardingSessionInvalidError()

    assignment = get_active_internal_assignment(actor)
    if assignment is None:
        raise InternalAccessDeniedError()

    if not _is_strict_int(session_mfa_verified_at):
        raise TenantMFARequiredError()
    if not UserMFA.objects.filter(user=actor, status=MFAStatus.ENABLED).exists():
        raise TenantMFARequiredError()

    actor_permissions = get_internal_role_permission_codes(assignment.role)
    if required_permission not in actor_permissions:
        raise InternalAccessDeniedError()

    return assignment, actor_permissions


def _resolve_internal_permission_requirement(view: Any, method: str) -> str:
    """Resolve the required internal PlatformPermission code for the current HTTP method."""
    by_method = getattr(view, "internal_permission_by_method", None)
    if isinstance(by_method, dict) and method in by_method:
        return str(by_method[method])
    required = getattr(view, "required_internal_permission", None)
    if isinstance(required, str) and required:
        return required
    raise RuntimeError(f"{view.__class__.__name__} must declare required_internal_permission.")


class HasInternalPermission(BasePermission):
    """Enforce all 5 cumulative §5.3 internal access conditions on /api/v1/internal/..."""

    def has_permission(self, request: Request, view: Any) -> bool:
        """Validate active user, active internal role + flag, verified MFA, and internal RBAC."""
        user = getattr(request, "user", None)
        if not user or not user.is_authenticated:
            return False

        assignment = get_active_internal_assignment(user)
        if assignment is None:
            raise InternalAccessDeniedError()

        mfa_verified_at = request.session.get("mfa_verified_at")
        if not _is_strict_int(mfa_verified_at):
            raise TenantMFARequiredError()
        if not UserMFA.objects.filter(user=user, status=MFAStatus.ENABLED).exists():
            raise TenantMFARequiredError()

        method = (request.method or "GET").upper()
        required_permission = _resolve_internal_permission_requirement(view, method)
        actor_permissions = get_internal_role_permission_codes(assignment.role)
        if required_permission not in actor_permissions:
            raise InternalAccessDeniedError()

        request.internal_assignment = assignment  # type: ignore[attr-defined]
        request.internal_permissions = actor_permissions  # type: ignore[attr-defined]
        return True
