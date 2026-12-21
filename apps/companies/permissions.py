"""Permission DRF tenant et garde de revalidation post-verrou RBAC/MFA/session (§3.7, §5.2)."""

from collections.abc import Callable
from typing import Any

from django.contrib.auth import HASH_SESSION_KEY
from rest_framework.permissions import BasePermission
from rest_framework.request import Request

from apps.companies.exceptions import (
    CompanyClosedError,
    CompanyStatusForbiddenError,
    OnboardingSessionInvalidError,
    TenantAccessDeniedError,
    TenantMFARequiredError,
)
from apps.companies.models import (
    Company,
    CompanyStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
    RolePermission,
)
from apps.companies.services.mfa_policy import user_requires_mandatory_mfa
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.sessions import is_session_hash_valid

OPERATIONAL_COMPANY_STATUSES: frozenset[str] = frozenset(
    {CompanyStatus.SANDBOX, CompanyStatus.ACTIVE}
)
READ_COMPANY_STATUSES: frozenset[str] = frozenset(
    {CompanyStatus.SANDBOX, CompanyStatus.ACTIVE, CompanyStatus.SUSPENDED}
)
OWNER_PROFILE_READ_STATUSES: frozenset[str] = frozenset(
    {
        CompanyStatus.PENDING_VALIDATION,
        CompanyStatus.SANDBOX,
        CompanyStatus.ACTIVE,
        CompanyStatus.SUSPENDED,
    }
)
CLOSEABLE_COMPANY_STATUSES: frozenset[str] = frozenset(
    {
        CompanyStatus.PENDING_VALIDATION,
        CompanyStatus.SANDBOX,
        CompanyStatus.ACTIVE,
        CompanyStatus.SUSPENDED,
    }
)

PostLockTenantGuard = Callable[[Company, User], None]


def _is_strict_int(value: object) -> bool:
    """Retourne True uniquement pour des horodatages entiers purs (hors booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def get_role_permission_codes(role: Role) -> frozenset[str]:
    """Récupère les codes PlatformPermission tenant actifs d'un rôle depuis PostgreSQL."""
    return frozenset(
        RolePermission.objects.filter(
            role=role,
            scope=RBACScope.TENANT,
            permission__scope=RBACScope.TENANT,
            permission__is_active=True,
        ).values_list("permission__code", flat=True)
    )


def assert_company_status_allowed(
    company: Company,
    membership: Membership,
    *,
    allowed_statuses: frozenset[str],
    allow_suspended_owner_only: bool = False,
) -> None:
    """Applique les règles opérationnelles §7.2 sur Company.status pour un membre vérifié."""
    if company.status == CompanyStatus.CLOSED:
        raise CompanyClosedError()

    if company.status == CompanyStatus.SUSPENDED and allow_suspended_owner_only:
        if membership.role.code == "owner":
            return
        raise CompanyStatusForbiddenError(
            "Seul un Owner actif peut révoquer une clé API lorsque l'entreprise est suspendue.",
            code="OWNER_REQUIRED_FOR_SUSPENDED_REVOKE",
        )

    if company.status not in allowed_statuses:
        raise CompanyStatusForbiddenError(
            f"Le statut '{company.status}' de l'entreprise ne permet pas cette opération.",
            code=f"COMPANY_{company.status.upper()}",
        )


def assert_actor_mandatory_mfa_satisfied(
    actor: User,
    *,
    session_mfa_verified_at: object,
) -> None:
    """Revérifie l'état MFA obligatoire en base PostgreSQL et l'horodatage entier de session."""
    if not user_requires_mandatory_mfa(actor):
        return
    if not _is_strict_int(session_mfa_verified_at):
        raise TenantMFARequiredError()
    has_enabled = UserMFA.objects.filter(user=actor, status=MFAStatus.ENABLED).exists()
    if not has_enabled:
        raise TenantMFARequiredError()


def verify_tenant_access_post_lock(
    *,
    company: Company,
    actor: User,
    session_hash: str | None,
    session_mfa_verified_at: object,
    required_permission: str,
    allowed_statuses: frozenset[str],
    allow_suspended_owner_only: bool = False,
) -> tuple[Membership, frozenset[str]]:
    """Revalide session, MFA, Membership actif, Company.status et RBAC tenant sous verrous."""
    if not actor.is_active or not is_session_hash_valid(actor, session_hash):
        raise OnboardingSessionInvalidError()

    assert_actor_mandatory_mfa_satisfied(
        actor,
        session_mfa_verified_at=session_mfa_verified_at,
    )

    membership = (
        Membership.objects.select_related("role")
        .filter(company=company, user=actor)
        .first()
    )
    if membership is None:
        raise TenantAccessDeniedError()

    if company.status == CompanyStatus.CLOSED:
        raise CompanyClosedError()

    if membership.status != MembershipStatus.ACTIVE:
        raise TenantAccessDeniedError()

    assert_company_status_allowed(
        company,
        membership,
        allowed_statuses=allowed_statuses,
        allow_suspended_owner_only=allow_suspended_owner_only,
    )

    actor_permissions = get_role_permission_codes(membership.role)
    if required_permission not in actor_permissions:
        raise TenantAccessDeniedError()

    return membership, actor_permissions


def build_tenant_post_lock_guard(
    request: Request,
    *,
    required_permission: str,
    allowed_statuses: frozenset[str],
    allow_suspended_owner_only: bool = False,
) -> PostLockTenantGuard:
    """Construit un garde PostLockGuard lié à la session HTTP et au contrat RBAC."""
    raw_session = request._request.session
    raw_hash = raw_session.get(HASH_SESSION_KEY)
    session_hash = raw_hash if isinstance(raw_hash, str) else None
    session_mfa_verified_at = raw_session.get("mfa_verified_at")

    def _guard(locked_company: Company, locked_user: User) -> None:
        verify_tenant_access_post_lock(
            company=locked_company,
            actor=locked_user,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            required_permission=required_permission,
            allowed_statuses=allowed_statuses,
            allow_suspended_owner_only=allow_suspended_owner_only,
        )

    return _guard


def _resolve_view_permission_requirement(view: Any, method: str) -> str:
    """Résout le code PlatformPermission tenant requis pour la méthode HTTP courante."""
    by_method = getattr(view, "tenant_permission_by_method", None)
    if isinstance(by_method, dict) and method in by_method:
        return str(by_method[method])
    required = getattr(view, "required_tenant_permission", None)
    if isinstance(required, str) and required:
        return required
    raise RuntimeError(f"{view.__class__.__name__} must declare required_tenant_permission.")


def _resolve_view_allowed_statuses(view: Any, method: str) -> frozenset[str]:
    """Résout les statuts Company autorisés pour la méthode HTTP courante."""
    by_method = getattr(view, "allowed_company_statuses_by_method", None)
    if isinstance(by_method, dict) and method in by_method:
        return frozenset(by_method[method])
    statuses = getattr(view, "allowed_company_statuses", OPERATIONAL_COMPANY_STATUSES)
    return frozenset(statuses)


class HasTenantPermission(BasePermission):
    """Garde RBAC tenant temps réel, statut d'entreprise et isolation inter-tenant (§5.2)."""

    def has_permission(self, request: Request, view: Any) -> bool:
        """Valide le company_id d'URL, l'adhésion active, Company.status et la permission."""
        user = getattr(request, "user", None)
        if not user or not user.is_authenticated:
            return False

        company_id = view.kwargs.get("company_id")
        if not company_id:
            raise TenantAccessDeniedError()

        company = Company.objects.filter(pk=company_id).first()
        if company is None:
            raise TenantAccessDeniedError()

        membership = (
            Membership.objects.select_related("role")
            .filter(company=company, user=user)
            .first()
        )
        # 403 uniforme si entreprise inexistante ou non-membre : aucune fuite d'existence.
        if membership is None:
            raise TenantAccessDeniedError()

        if company.status == CompanyStatus.CLOSED:
            raise CompanyClosedError()

        if membership.status != MembershipStatus.ACTIVE:
            raise TenantAccessDeniedError()

        method = (request.method or "GET").upper()
        required_permission = _resolve_view_permission_requirement(view, method)
        allowed_statuses = _resolve_view_allowed_statuses(view, method)
        allow_suspended_owner_only = bool(getattr(view, "allow_suspended_owner_only", False))

        assert_company_status_allowed(
            company,
            membership,
            allowed_statuses=allowed_statuses,
            allow_suspended_owner_only=allow_suspended_owner_only,
        )

        actor_permissions = get_role_permission_codes(membership.role)
        if required_permission not in actor_permissions:
            raise TenantAccessDeniedError()

        request.tenant_company = company  # type: ignore[attr-defined]
        request.tenant_membership = membership  # type: ignore[attr-defined]
        request.tenant_permissions = actor_permissions  # type: ignore[attr-defined]
        return True
