"""Service de construction du profil utilisateur et de son état MFA pour /api/v1/auth/me."""

from collections.abc import Callable
from typing import Any

from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.mfa_policy import is_mfa_mandatory_for_user

TenantMembershipsLoader = Callable[[User], list[dict[str, Any]]]

_tenant_memberships_loader: TenantMembershipsLoader | None = None


def register_tenant_memberships_loader(loader: TenantMembershipsLoader) -> None:
    """Enregistre le chargeur d'appartenances tenant sans cycle d'imports entre apps."""
    global _tenant_memberships_loader
    _tenant_memberships_loader = loader


def load_active_tenant_memberships(user: User) -> list[dict[str, Any]]:
    """Charge les appartenances tenant actives via le chargeur injecté."""
    if _tenant_memberships_loader is None:
        raise RuntimeError(
            "Tenant memberships loader is not configured. "
            "Call config.auth_wiring.configure_auth_wiring()."
        )
    return list(_tenant_memberships_loader(user))


def _has_verified_mfa_in_session(session: Any) -> bool:
    """Retourne True uniquement si mfa_verified_at en session est un entier strict."""
    if session is None:
        return False
    mfa_verified_at = session.get("mfa_verified_at")
    return isinstance(mfa_verified_at, int) and not isinstance(mfa_verified_at, bool)


def build_auth_me_payload(*, user: User, session: Any) -> dict[str, Any]:
    """Construit le payload sûr de GET /api/v1/auth/me sans aucune donnée staff interne."""
    mfa_enabled = UserMFA.objects.filter(user=user, status=MFAStatus.ENABLED).exists()
    mfa_mandatory = is_mfa_mandatory_for_user(user)
    mfa_verified = mfa_enabled and _has_verified_mfa_in_session(session)

    return {
        "user": {
            "id": str(user.id),
            "email": user.email,
            "is_email_verified": user.is_email_verified,
            "mfa_enabled": mfa_enabled,
            "mfa_mandatory": mfa_mandatory,
            "mfa_verified": mfa_verified,
        },
        "memberships": load_active_tenant_memberships(user),
    }
