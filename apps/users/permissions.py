"""Permission DRF exigeant un MFA vérifié dès que user_requires_mandatory_mfa vaut True."""

from typing import Any

from rest_framework.permissions import BasePermission
from rest_framework.request import Request

from apps.users.models import MFAStatus, UserMFA
from apps.users.services.mfa_policy import is_mfa_mandatory_for_user


class RequireMFAIfMandatory(BasePermission):
    """Exige un timestamp entier mfa_verified_at et un MFA activé si obligatoire."""

    code = "MFA_REQUIRED"
    message = {
        "code": "MFA_REQUIRED",
        "detail": "La vérification MFA est requise pour accéder à cette ressource.",
    }

    def has_permission(self, request: Request, view: Any) -> bool:
        """Autorise les comptes non obligatoires ; exige MFA activé et mfa_verified_at entier."""
        user = getattr(request, "user", None)
        if not user or not user.is_authenticated:
            return False

        if not is_mfa_mandatory_for_user(user):
            return True

        mfa_verified_at = request.session.get("mfa_verified_at")
        if not isinstance(mfa_verified_at, int) or isinstance(mfa_verified_at, bool):
            return False

        return UserMFA.objects.filter(
            user=user,
            status=MFAStatus.ENABLED,
        ).exists()
