"""DRF permissions for the disjoint B2B API key surface (§4, §5.1, §8)."""

from typing import Any

from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import BasePermission
from rest_framework.request import Request

from apps.api_keys.models import APIKey, APIKeyScopeAssignment


class IsAPIKeyAuthenticated(BasePermission):
    """Require authentication via ApiKeyAuthentication (strictly rejects session-only requests)."""

    def has_permission(self, request: Request, view: Any) -> bool:
        """Allow only requests carrying a verified APIKey in request.auth and request.api_key."""
        api_key = getattr(request, "api_key", None)
        return isinstance(request.auth, APIKey) and isinstance(api_key, APIKey)


def _resolve_required_scope(view: Any, method: str) -> str:
    """Resolve the required APIKeyScope code from view attributes."""
    by_method = getattr(view, "api_key_scope_by_method", None)
    if isinstance(by_method, dict) and method in by_method:
        return str(by_method[method])
    required = getattr(view, "required_api_key_scope", None)
    if isinstance(required, str) and required:
        return required
    raise RuntimeError(f"{view.__class__.__name__} must declare required_api_key_scope.")


class HasAPIKeyScope(BasePermission):
    """Require an active APIKeyScopeAssignment matching the endpoint's scope_code (§5.1).

    Supports both:
    - parameterized usage in permission_classes: ``HasAPIKeyScope("api_key:whoami")``
    - declarative usage on views declaring ``required_api_key_scope`` / ``api_key_scope_by_method``.
    """

    def __init__(self, scope_code: str | None = None) -> None:
        self.scope_code = scope_code

    def __call__(self) -> "HasAPIKeyScope":
        """Allow DRF's ``permission()`` instantiation when passed as ``HasAPIKeyScope('...')``."""
        return self

    def has_permission(self, request: Request, view: Any) -> bool:
        """Query PostgreSQL directly to verify the API key holds the active required scope."""
        api_key = getattr(request, "api_key", None)
        if not isinstance(request.auth, APIKey) or not isinstance(api_key, APIKey):
            return False

        method = (request.method or "GET").upper()
        required_scope = self.scope_code or _resolve_required_scope(view, method)

        has_scope = APIKeyScopeAssignment.objects.filter(
            api_key=api_key,
            scope__code=required_scope,
            scope__is_active=True,
        ).exists()
        if not has_scope:
            raise PermissionDenied(
                {
                    "code": "MISSING_API_KEY_SCOPE",
                    "detail": f"La clé API ne dispose pas du scope requis : {required_scope}.",
                }
            )
        return True
