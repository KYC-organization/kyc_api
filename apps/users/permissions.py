"""DRF permission enforcing verified MFA whenever user_requires_mandatory_mfa is True."""

from typing import Any

from rest_framework.permissions import BasePermission
from rest_framework.request import Request

from apps.users.models import MFAStatus, UserMFA
from apps.users.services.mfa_policy import is_mfa_mandatory_for_user


class RequireMFAIfMandatory(BasePermission):
    """Require an integer mfa_verified_at timestamp and enabled MFA only when mandatory."""

    code = "MFA_REQUIRED"
    message = {
        "code": "MFA_REQUIRED",
        "detail": "La vérification MFA est requise pour accéder à cette ressource.",
    }

    def has_permission(self, request: Request, view: Any) -> bool:
        """Allow non-mandatory users; require enabled MFA and integer session mfa_verified_at."""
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
