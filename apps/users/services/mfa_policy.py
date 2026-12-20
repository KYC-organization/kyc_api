"""Project-level dependency injection slot for mandatory MFA evaluation in apps.users."""

from collections.abc import Callable

from apps.users.models import User

MFARequiredChecker = Callable[[User], bool]

_mfa_required_checker: MFARequiredChecker | None = None


def register_mfa_required_checker(checker: MFARequiredChecker) -> None:
    """Register the project-level mandatory MFA evaluator without app import cycles."""
    global _mfa_required_checker
    _mfa_required_checker = checker


def is_mfa_mandatory_for_user(user: User) -> bool:
    """Evaluate mandatory MFA for a user via the injected checker (fail-closed if unwired)."""
    if _mfa_required_checker is None:
        raise RuntimeError(
            "Mandatory MFA checker is not configured. "
            "Call config.auth_wiring.configure_auth_wiring()."
        )
    return bool(_mfa_required_checker(user))
