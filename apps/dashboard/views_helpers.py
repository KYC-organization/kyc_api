"""Socle HTTP, en-têtes de sécurité et utilitaires partagés des vues Dashboard."""

from typing import Any

from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.companies.exceptions import CompanyError
from apps.companies.models import Company
from apps.companies.permissions import READ_COMPANY_STATUSES, HasTenantPermission
from apps.dashboard.exceptions import DashboardError
from apps.dashboard.pagination import DashboardPagination
from apps.usage.exceptions import UsageError
from apps.users.permissions import RequireMFAIfMandatory


def apply_dashboard_security_headers(response: Any) -> Any:
    """Applique les en-têtes anti-cache et anti-sniffing sur chaque réponse Dashboard."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    response["X-Content-Type-Options"] = "nosniff"
    return response


def extract_query_mapping(request: Request) -> dict[str, Any]:
    """Extrait les paramètres de requête HTTP sous forme de mapping plat."""
    return {key: request.query_params.get(key) for key in request.query_params}


def extract_audit_request_meta(request: Request) -> dict[str, str]:
    """Extrait les métadonnées techniques minimales pour journaliser un export."""
    return {
        "request_id": request.META.get("HTTP_X_REQUEST_ID", ""),
    }


def paginate_dashboard_queryset(
    view: APIView,
    request: Request,
    queryset: Any,
    serializer_class: type[Any],
) -> Response:
    """Pagine et sérialise un QuerySet tenant via DashboardPagination."""
    paginator = DashboardPagination()
    page = paginator.paginate_queryset(queryset, request, view=view)
    serializer = serializer_class(page, many=True)
    return paginator.get_paginated_response(serializer.data)


class BaseDashboardAPIView(APIView):
    """Socle commun Dashboard : session, MFA obligatoire, HasTenantPermission et no-store."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasTenantPermission]
    allowed_company_statuses = READ_COMPANY_STATUSES

    def finalize_response(
        self,
        request: Request,
        response: Response,
        *args: Any,
        **kwargs: Any,
    ) -> Response:
        """Ajoute systématiquement no-store, no-cache et nosniff aux réponses."""
        finalized = super().finalize_response(request, response, *args, **kwargs)
        return apply_dashboard_security_headers(finalized)

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit les erreurs métier connues en payload uniforme {code, detail}."""
        if isinstance(exc, CompanyError):
            return Response(exc.to_payload(), status=exc.status_code)
        if isinstance(exc, DashboardError):
            return Response(exc.to_payload(), status=exc.http_status)
        if isinstance(exc, UsageError):
            return Response(exc.to_payload(), status=exc.http_status)
        return super().handle_exception(exc)

    def get_tenant_company(self, request: Request) -> Company:
        """Retourne l'entreprise validée par HasTenantPermission."""
        return request.tenant_company  # type: ignore[attr-defined, no-any-return]
