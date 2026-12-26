"""Socle HTTP, pagination, projection JSON sûre et en-têtes sécurité internal_admin."""

from collections.abc import Callable
from decimal import Decimal
from typing import Any

from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.companies.exceptions import CompanyError
from apps.companies.internal_permissions import HasInternalPermission
from apps.companies.models import CompanyApplication
from apps.internal_admin.exceptions import InternalAdminError, InternalAdminValidationError
from apps.users.permissions import RequireMFAIfMandatory


class InternalAdminPagination(PageNumberPagination):
    """Pagination standard bornée pour les listes internes (25 par défaut, max 100)."""

    page_size = 25
    page_size_query_param = "page_size"
    max_page_size = 100


def apply_internal_security_headers(response: Any) -> Any:
    """Applique no-store, no-cache et nosniff sur toutes les réponses internes."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    response["X-Content-Type-Options"] = "nosniff"
    return response


def extract_request_id(request: Request) -> str:
    """Extrait l'identifiant de corrélation HTTP pour l'audit."""
    return request.META.get("HTTP_X_REQUEST_ID", "")


def validate_serializer_data(serializer_cls: type[Any], data: Any) -> dict[str, Any]:
    """Valide un payload DRF et lève InternalAdminValidationError en cas d'erreur."""
    serializer = serializer_cls(data=data)
    if not serializer.is_valid():
        raise InternalAdminValidationError(
            "Données d'administration interne invalides.",
            code="INVALID_INTERNAL_ADMIN_PAYLOAD",
        )
    return dict(serializer.validated_data)


def convert_decimals_to_str(value: Any) -> Any:
    """Convertit récursivement les Decimal en chaînes décimales sans jamais utiliser float."""
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, dict):
        return {key: convert_decimals_to_str(item) for key, item in value.items()}
    if isinstance(value, list):
        return [convert_decimals_to_str(item) for item in value]
    return value


def serialize_application(application: CompanyApplication) -> dict[str, Any]:
    """Projette un dossier CompanyApplication avec le résumé de son entreprise."""
    company = application.company
    return {
        "id": str(application.id),
        "company_id": str(application.company_id),
        "company_name": company.name,
        "company_slug": company.slug,
        "company_status": company.status,
        "application_type": application.application_type,
        "status": application.status,
        "legal_name": application.legal_name,
        "registration_number": application.registration_number,
        "tax_id": application.tax_id,
        "registered_address": application.registered_address,
        "business_sector": application.business_sector,
        "contact_email": application.contact_email,
        "contact_phone": application.contact_phone,
        "rejection_reason": application.rejection_reason,
        "submitted_at": application.submitted_at.isoformat() if application.submitted_at else None,
        "reviewed_at": application.reviewed_at.isoformat() if application.reviewed_at else None,
        "created_at": application.created_at.isoformat(),
        "updated_at": application.updated_at.isoformat(),
    }


def paginate_items(
    view: APIView,
    request: Request,
    queryset: Any,
    serializer_fn: Callable[[Any], dict[str, Any]],
) -> Response:
    """Pagine et projette une liste d'objets via InternalAdminPagination."""
    paginator = InternalAdminPagination()
    page = paginator.paginate_queryset(queryset, request, view=view)
    data = [serializer_fn(item) for item in (page or [])]
    return paginator.get_paginated_response(data)


def build_created_response(payload: dict[str, Any]) -> Response:
    """Retourne une réponse HTTP 201 Created."""
    return Response(payload, status=status.HTTP_201_CREATED)


class BaseInternalAdminAPIView(APIView):
    """Socle interne : session + MFA + HasInternalPermission + CSRF + no-store."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasInternalPermission]

    def finalize_response(
        self,
        request: Request,
        response: Response,
        *args: Any,
        **kwargs: Any,
    ) -> Response:
        """Applique les en-têtes de sécurité anti-cache et anti-sniffing."""
        finalized = super().finalize_response(request, response, *args, **kwargs)
        return apply_internal_security_headers(finalized)

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit les erreurs métier connues en {code, detail}."""
        if isinstance(exc, CompanyError):
            return Response(exc.to_payload(), status=exc.status_code)
        if isinstance(exc, InternalAdminError):
            return Response(exc.to_payload(), status=exc.http_status)
        return super().handle_exception(exc)
