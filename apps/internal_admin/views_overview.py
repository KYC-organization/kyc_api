"""Vues API internes : vue d'ensemble globale et dossiers entreprises."""

import uuid

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response

from apps.companies.internal_permissions import IsActiveInternalStaff
from apps.internal_admin.openapi import (
    build_applications_parameters,
    build_overview_parameters,
)
from apps.internal_admin.serializers import (
    InternalAdminApplicationItemSerializer,
    InternalAdminApplicationListResponseSerializer,
    InternalAdminErrorResponseSerializer,
    InternalMeResponseSerializer,
    InternalOverviewResponseSerializer,
)
from apps.internal_admin.services.applications import (
    get_internal_application_detail,
    list_internal_applications,
    parse_application_filters,
)
from apps.internal_admin.services.overview import (
    get_internal_overview,
    parse_overview_filters,
)
from apps.internal_admin.views_helpers import (
    BaseInternalAdminAPIView,
    convert_decimals_to_str,
    paginate_items,
    serialize_application,
)
from apps.users.permissions import RequireMFAIfMandatory


class InternalMeView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/me — profil staff interne actif et permissions RBAC."""

    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, IsActiveInternalStaff]

    @extend_schema(
        operation_id="v1_internal_me_retrieve",
        tags=["Internal Admin"],
        summary="Consulter la session et les permissions RBAC du staff interne",
        responses={
            200: InternalMeResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Retourne l'utilisateur interne, son rôle actif et ses permissions triées."""
        assignment = request.internal_assignment  # type: ignore[attr-defined]
        actor_permissions = request.internal_permissions  # type: ignore[attr-defined]
        payload = {
            "user": {
                "id": str(request.user.id),
                "email": request.user.email,
            },
            "role": {
                "id": str(assignment.role_id),
                "code": assignment.role.code,
                "name": assignment.role.name,
            },
            "permissions": sorted(actor_permissions),
        }
        return Response(payload, status=status.HTTP_200_OK)


class InternalOverviewView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/overview — synthèse globale UTC sans PII."""

    required_internal_permission = "internal.overview.read"

    @extend_schema(
        operation_id="v1_internal_overview_retrieve",
        tags=["Internal Admin"],
        summary="Consulter la vue d'ensemble globale SikaID",
        parameters=build_overview_parameters(),
        responses={
            200: InternalOverviewResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Retourne les agrégats globaux en UTC avec montants Decimal en chaînes."""
        filters = parse_overview_filters(request.query_params)
        overview = get_internal_overview(filters)
        return Response(convert_decimals_to_str(overview), status=status.HTTP_200_OK)


class InternalApplicationListView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/applications — liste filtrable des dossiers entreprises."""

    required_internal_permission = "internal.companies.read"

    @extend_schema(
        operation_id="v1_internal_applications_list",
        tags=["Internal Admin"],
        summary="Lister les dossiers d'onboarding et de production",
        parameters=build_applications_parameters(),
        responses={
            200: InternalAdminApplicationListResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Retourne les dossiers CompanyApplication paginés et filtrables."""
        filters = parse_application_filters(request.query_params)
        queryset = list_internal_applications(filters)
        return paginate_items(self, request, queryset, serialize_application)


class InternalApplicationDetailView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/applications/{application_id} — détail d'un dossier."""

    required_internal_permission = "internal.companies.read"

    @extend_schema(
        operation_id="v1_internal_applications_retrieve",
        tags=["Internal Admin"],
        summary="Consulter le détail d'un dossier entreprise",
        responses={
            200: InternalAdminApplicationItemSerializer,
            403: InternalAdminErrorResponseSerializer,
            404: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request, application_id: uuid.UUID) -> Response:
        """Retourne le détail complet d'un dossier ou 404 s'il est inconnu."""
        application = get_internal_application_detail(application_id)
        return Response(serialize_application(application), status=status.HTTP_200_OK)
