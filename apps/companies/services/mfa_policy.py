"""Authoritative mandatory MFA policy evaluated from internal and tenant RBAC tables."""

from apps.companies.models import (
    CompanyStatus,
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Membership,
    MembershipStatus,
)
from apps.users.models import User


def user_requires_mandatory_mfa(user: User) -> bool:
    """Return True when the user holds a role subject to mandatory MFA (§3.3).

    Scope:
    - Any active InternalRoleAssignment (internal SikaID staff), OR
    - Any active tenant Membership with role code 'owner' or 'admin' on a company
      whose status is NOT 'closed'.
    """
    has_active_internal_role = InternalRoleAssignment.objects.filter(
        user=user,
        status=InternalRoleAssignmentStatus.ACTIVE,
    ).exists()
    if has_active_internal_role:
        return True

    return (
        Membership.objects.filter(
            user=user,
            status=MembershipStatus.ACTIVE,
            role__code__in=("owner", "admin"),
        )
        .exclude(company__status=CompanyStatus.CLOSED)
        .exists()
    )
