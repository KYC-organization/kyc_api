"""Project-level auth wiring injecting apps.companies policies into apps.users without cycles."""


def configure_auth_wiring() -> None:
    """Inject user_requires_mandatory_mfa from apps.companies into apps.users."""
    from apps.companies.services.mfa_policy import user_requires_mandatory_mfa
    from apps.users.services.mfa_policy import register_mfa_required_checker

    register_mfa_required_checker(user_requires_mandatory_mfa)
