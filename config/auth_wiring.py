"""Câblage d'authentification injectant les règles apps.companies dans apps.users sans cycle."""


def configure_auth_wiring() -> None:
    """Injecte les politiques et requêtes apps.companies dans apps.users sans cycle."""
    from apps.companies.services.me import get_active_tenant_memberships_for_user
    from apps.companies.services.mfa_policy import user_requires_mandatory_mfa
    from apps.users.services.me import register_tenant_memberships_loader
    from apps.users.services.mfa_policy import register_mfa_required_checker

    register_mfa_required_checker(user_requires_mandatory_mfa)
    register_tenant_memberships_loader(get_active_tenant_memberships_for_user)
