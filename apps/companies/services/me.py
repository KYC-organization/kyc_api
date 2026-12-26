"""Service d'agrégation des appartenances entreprises actives pour /api/v1/auth/me."""

from typing import Any

from django.db.models import Prefetch

from apps.companies.models import (
    CompanyStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    RolePermission,
)
from apps.users.models import User


def _serialize_active_membership(membership: Membership) -> dict[str, Any]:
    """Projette une adhésion tenant active avec ses codes de permissions triés."""
    permissions = sorted(
        {
            role_permission.permission.code
            for role_permission in membership.role.role_permissions.all()
        }
    )
    return {
        "company_id": str(membership.company_id),
        "company_name": membership.company.name,
        "company_status": membership.company.status,
        "membership_id": str(membership.id),
        "role_code": membership.role.code,
        "role_name": membership.role.name,
        "is_system_role": membership.role.is_system,
        "permissions": permissions,
    }


def get_active_tenant_memberships_for_user(user: User) -> list[dict[str, Any]]:
    """Retourne les appartenances actives de l'utilisateur hors entreprises fermées."""
    active_tenant_permissions = Prefetch(
        "role__role_permissions",
        queryset=RolePermission.objects.select_related("permission").filter(
            scope=RBACScope.TENANT,
            permission__scope=RBACScope.TENANT,
            permission__is_active=True,
        ),
    )
    memberships = (
        Membership.objects.select_related("company", "role")
        .prefetch_related(active_tenant_permissions)
        .filter(user=user, status=MembershipStatus.ACTIVE)
        .exclude(company__status=CompanyStatus.CLOSED)
        .order_by("company__name", "company_id")
    )
    return [_serialize_active_membership(membership) for membership in memberships]
