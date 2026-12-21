"""Point d'injection projet pour évaluer le MFA obligatoire dans apps.users."""

from collections.abc import Callable

from apps.users.models import User

MFARequiredChecker = Callable[[User], bool]

_mfa_required_checker: MFARequiredChecker | None = None


def register_mfa_required_checker(checker: MFARequiredChecker) -> None:
    """Enregistre l'évaluateur de MFA obligatoire sans cycles d'imports entre apps."""
    global _mfa_required_checker
    _mfa_required_checker = checker


def is_mfa_mandatory_for_user(user: User) -> bool:
    """Évalue le MFA obligatoire via le contrôleur injecté (fail-closed si non câblé)."""
    if _mfa_required_checker is None:
        raise RuntimeError(
            "Mandatory MFA checker is not configured. "
            "Call config.auth_wiring.configure_auth_wiring()."
        )
    return bool(_mfa_required_checker(user))
