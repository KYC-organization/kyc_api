"""Politique MFA obligatoire évaluée depuis les tables RBAC internes et tenant."""

from apps.companies.models import (
    CompanyStatus,
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Membership,
    MembershipStatus,
)
from apps.users.models import User


def user_requires_mandatory_mfa(user: User) -> bool:
    """Retourne True lorsque l'utilisateur détient un rôle soumis au MFA obligatoire (§3.3).

    Périmètre :
    - Toute affectation InternalRoleAssignment active (personnel interne SikaID), OU
    - Toute adhésion tenant active avec le rôle 'owner' ou 'admin' dans une entreprise
      dont le statut n'est PAS 'closed'.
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
