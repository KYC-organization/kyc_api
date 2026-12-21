"""Câblage d'authentification injectant les règles apps.companies dans apps.users sans cycle."""


def configure_auth_wiring() -> None:
    """Injecte user_requires_mandatory_mfa de apps.companies dans apps.users."""
    from apps.companies.services.mfa_policy import user_requires_mandatory_mfa
    from apps.users.services.mfa_policy import register_mfa_required_checker

    register_mfa_required_checker(user_requires_mandatory_mfa)
