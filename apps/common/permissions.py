"""Permissions DRF partagées pour la supervision et l'accès OpenAPI."""

from typing import Any

from rest_framework.permissions import BasePermission
from rest_framework.request import Request

from apps.companies.internal_permissions import get_active_internal_assignment
from apps.users.models import MFAStatus, UserMFA


def _is_strict_int(value: object) -> bool:
    """Retourne True uniquement pour des horodatages entiers purs (hors booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


class IsActiveInternalStaffForDocs(BasePermission):
    """Restreint OpenAPI/Swagger/ReDoc en production au staff interne actif avec MFA."""

    def has_permission(self, request: Request, view: Any) -> bool:
        """Vérifie session authentifiée, rôle interne actif et MFA vérifiée en session."""
        user = getattr(request, "user", None)
        if not user or not user.is_authenticated:
            return False
        if get_active_internal_assignment(user) is None:
            return False

        raw_session = getattr(request, "session", None)
        if raw_session is None:
            return False
        mfa_verified_at = raw_session.get("mfa_verified_at")
        if not _is_strict_int(mfa_verified_at):
            return False
        return UserMFA.objects.filter(user=user, status=MFAStatus.ENABLED).exists()
