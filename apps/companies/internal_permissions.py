"""Permission DRF interne et vérificateur post-verrou RBAC/MFA/session (§4, §5.3)."""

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
    """Retourne True uniquement pour des horodatages entiers purs (hors booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def get_internal_role_permission_codes(role: Role) -> frozenset[str]:
    """Récupère les codes PlatformPermission internes actifs d'un rôle depuis PostgreSQL."""
    return frozenset(
        RolePermission.objects.filter(
            role=role,
            scope=RBACScope.INTERNAL,
            permission__scope=RBACScope.INTERNAL,
            permission__is_active=True,
        ).values_list("permission__code", flat=True)
    )


def get_active_internal_assignment(user: User) -> InternalRoleAssignment | None:
    """Retourne l'affectation interne active de l'utilisateur si is_internal_staff est cohérent."""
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
    """Revalide session, statut interne actif, MFA vérifié et RBAC interne après verrou (§5.3)."""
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
    """Résout le code PlatformPermission interne requis pour la méthode HTTP courante."""
    by_method = getattr(view, "internal_permission_by_method", None)
    if isinstance(by_method, dict) and method in by_method:
        return str(by_method[method])
    required = getattr(view, "required_internal_permission", None)
    if isinstance(required, str) and required:
        return required
    raise RuntimeError(f"{view.__class__.__name__} must declare required_internal_permission.")


def _resolve_active_internal_staff_context(
    request: Request,
) -> tuple[InternalRoleAssignment, frozenset[str]] | None:
    """Valide session staff interne actif + MFA et retourne (assignment, permissions)."""
    user = getattr(request, "user", None)
    if not user or not user.is_authenticated:
        return None

    assignment = get_active_internal_assignment(user)
    if assignment is None:
        raise InternalAccessDeniedError()

    mfa_verified_at = request.session.get("mfa_verified_at")
    if not _is_strict_int(mfa_verified_at):
        raise TenantMFARequiredError()
    if not UserMFA.objects.filter(user=user, status=MFAStatus.ENABLED).exists():
        raise TenantMFARequiredError()

    actor_permissions = get_internal_role_permission_codes(assignment.role)
    return assignment, actor_permissions


class IsActiveInternalStaff(BasePermission):
    """Autorise tout membre actif du staff interne avec MFA vérifiée (sans rôle précis)."""

    def has_permission(self, request: Request, view: Any) -> bool:
        """Valide compte actif, rôle interne + flag cohérent et MFA vérifiée."""
        context = _resolve_active_internal_staff_context(request)
        if context is None:
            return False
        assignment, actor_permissions = context
        request.internal_assignment = assignment  # type: ignore[attr-defined]
        request.internal_permissions = actor_permissions  # type: ignore[attr-defined]
        return True


class HasInternalPermission(BasePermission):
    """Applique les 5 conditions cumulatives d'accès interne (§5.3) sur /api/v1/internal/..."""

    def has_permission(self, request: Request, view: Any) -> bool:
        """Valide compte actif, rôle interne + flag cohérent, MFA vérifié et RBAC interne."""
        context = _resolve_active_internal_staff_context(request)
        if context is None:
            return False
        assignment, actor_permissions = context

        method = (request.method or "GET").upper()
        required_permission = _resolve_internal_permission_requirement(view, method)
        if required_permission not in actor_permissions:
            raise InternalAccessDeniedError()

        request.internal_assignment = assignment  # type: ignore[attr-defined]
        request.internal_permissions = actor_permissions  # type: ignore[attr-defined]
        return True
