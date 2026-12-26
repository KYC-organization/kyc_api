"""Vues OpenAPI/Swagger/ReDoc conditionnées par OPENAPI_DOCS_ENABLED."""

from typing import Any

from django.conf import settings
from django.http import Http404
from drf_spectacular.views import (
    SpectacularAPIView,
    SpectacularRedocView,
    SpectacularSwaggerView,
)
from rest_framework.permissions import AllowAny, BasePermission

from apps.common.permissions import IsActiveInternalStaffForDocs


class _OpenAPIDocsGateMixin:
    """Retourne 404 si OPENAPI_DOCS_ENABLED est désactivé et applique la garde staff."""

    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        """Coupe immédiatement l'accès (404) lorsque la doc OpenAPI est désactivée."""
        if not getattr(settings, "OPENAPI_DOCS_ENABLED", False):
            raise Http404("OpenAPI documentation is disabled.")
        return super().dispatch(request, *args, **kwargs)  # type: ignore[misc]

    def get_permissions(self) -> list[BasePermission]:
        """Exige un membre du staff interne actif (MFA vérifiée) lorsque requis."""
        if getattr(settings, "OPENAPI_REQUIRE_INTERNAL_STAFF", False):
            return [IsActiveInternalStaffForDocs()]
        return [AllowAny()]

    def finalize_response(self, request: Any, response: Any, *args: Any, **kwargs: Any) -> Any:
        """Empêche la mise en cache des schémas lorsqu'ils sont protégés par session interne."""
        finalized = super().finalize_response(request, response, *args, **kwargs)  # type: ignore[misc]
        if getattr(settings, "OPENAPI_REQUIRE_INTERNAL_STAFF", False):
            finalized["Cache-Control"] = "no-store"
            finalized["Pragma"] = "no-cache"
        return finalized


class GatedSpectacularAPIView(_OpenAPIDocsGateMixin, SpectacularAPIView):
    """Endpoint /api/schema/ protégé par OPENAPI_DOCS_ENABLED."""


class GatedSpectacularSwaggerView(_OpenAPIDocsGateMixin, SpectacularSwaggerView):
    """Endpoint /api/docs/ protégé par OPENAPI_DOCS_ENABLED."""


class GatedSpectacularRedocView(_OpenAPIDocsGateMixin, SpectacularRedocView):
    """Endpoint /api/redoc/ protégé par OPENAPI_DOCS_ENABLED."""
