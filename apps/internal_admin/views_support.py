"""Vues API de support multi-tenant (/api/v1/internal/support/..., sans slash final)."""

import uuid

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response

from apps.internal_admin.openapi import (
    build_support_notes_parameters,
    build_support_usage_parameters,
    build_support_verifications_parameters,
    build_support_webhook_deliveries_parameters,
)
from apps.internal_admin.serializers import (
    InternalAdminErrorResponseSerializer,
    InternalSupportCompanyOverviewResponseSerializer,
    InternalSupportNoteCreateSerializer,
    InternalSupportNoteListResponseSerializer,
    InternalSupportNoteResponseSerializer,
    InternalSupportUsageListResponseSerializer,
    InternalSupportVerificationListResponseSerializer,
    InternalSupportVerificationResponseSerializer,
    InternalSupportWebhookDeliveryListResponseSerializer,
    InternalSupportWebhookDeliveryResponseSerializer,
    InternalSupportWebhookReplaySerializer,
)
from apps.internal_admin.services.support import (
    create_support_note,
    get_support_company_overview,
    get_support_verification_detail,
    get_support_webhook_delivery_detail,
    list_support_notes,
    list_support_usage_records,
    list_support_verifications,
    list_support_webhook_deliveries,
    parse_support_usage_filters,
    parse_support_verification_filters,
    parse_support_webhook_filters,
    replay_failed_webhook_delivery,
    serialize_support_note,
    serialize_support_usage_record,
    serialize_support_verification,
    serialize_support_webhook_delivery,
)
from apps.internal_admin.views_helpers import (
    BaseInternalAdminAPIView,
    build_created_response,
    extract_request_id,
    paginate_items,
    validate_serializer_data,
)


class InternalSupportCompanyOverviewView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/support/companies/{company_id}/overview."""

    required_internal_permission = "internal.support.read"

    @extend_schema(
        operation_id="v1_internal_support_company_overview_retrieve",
        tags=["Internal Support"],
        summary="Consulter la fiche support consolidée d'une entreprise",
        responses={
            200: InternalSupportCompanyOverviewResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
            404: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne l'état consolidé de l'entreprise sans montants financiers."""
        return Response(get_support_company_overview(company_id), status=status.HTTP_200_OK)


class InternalSupportCompanyNoteListCreateView(BaseInternalAdminAPIView):
    """GET/POST /api/v1/internal/support/companies/{company_id}/notes."""

    required_internal_permission = "internal.support.read"
    internal_permission_by_method = {
        "GET": "internal.support.read",
        "POST": "internal.support.manage",
    }

    @extend_schema(
        operation_id="v1_internal_support_company_notes_list",
        tags=["Internal Support"],
        summary="Lister les notes support internes d'une entreprise",
        parameters=build_support_notes_parameters(),
        responses={
            200: InternalSupportNoteListResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
            404: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne les notes support append-only paginées de l'entreprise."""
        category = request.query_params.get("category")
        queryset = list_support_notes(company_id, category=category)
        return paginate_items(self, request, queryset, serialize_support_note)

    @extend_schema(
        operation_id="v1_internal_support_company_notes_create",
        tags=["Internal Support"],
        summary="Ajouter une note support interne (append-only)",
        request=InternalSupportNoteCreateSerializer,
        responses={
            201: InternalSupportNoteResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
            404: InternalAdminErrorResponseSerializer,
        },
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Crée une note support append-only non visible par le client."""
        data = validate_serializer_data(InternalSupportNoteCreateSerializer, request.data)
        assignment = getattr(request, "internal_assignment", None)
        role_code = assignment.role.code if assignment is not None and assignment.role.code else ""
        note = create_support_note(
            company_id=company_id,
            actor_user=request.user,
            author_role_code=role_code,
            category=data["category"],
            body=data["body"],
            target_type=data["target_type"],
            target_id=data["target_id"],
            request_id=extract_request_id(request),
        )
        return build_created_response(serialize_support_note(note))


class InternalSupportVerificationListView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/support/verifications."""

    required_internal_permission = "internal.support.read"

    @extend_schema(
        operation_id="v1_internal_support_verifications_list",
        tags=["Internal Support"],
        summary="Rechercher des vérifications en vue support (sans PII)",
        parameters=build_support_verifications_parameters(),
        responses={
            200: InternalSupportVerificationListResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Retourne les métadonnées techniques sûres des vérifications filtrées."""
        filters = parse_support_verification_filters(request.query_params)
        queryset = list_support_verifications(filters)
        return paginate_items(self, request, queryset, serialize_support_verification)


class InternalSupportVerificationDetailView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/support/verifications/{verification_id}."""

    required_internal_permission = "internal.support.read"

    @extend_schema(
        operation_id="v1_internal_support_verifications_retrieve",
        tags=["Internal Support"],
        summary="Consulter le diagnostic technique d'une vérification (sans PII)",
        responses={
            200: InternalSupportVerificationResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
            404: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request, verification_id: uuid.UUID) -> Response:
        """Retourne la projection technique sûre d'une vérification ou 404."""
        verification = get_support_verification_detail(verification_id)
        return Response(
            serialize_support_verification(verification),
            status=status.HTTP_200_OK,
        )


class InternalSupportWebhookDeliveryListView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/support/webhook-deliveries."""

    required_internal_permission = "internal.support.read"

    @extend_schema(
        operation_id="v1_internal_support_webhook_deliveries_list",
        tags=["Internal Support"],
        summary="Lister les livraisons webhook en vue support",
        parameters=build_support_webhook_deliveries_parameters(),
        responses={
            200: InternalSupportWebhookDeliveryListResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Retourne les livraisons webhook sans secret et sans query string URL."""
        filters = parse_support_webhook_filters(request.query_params)
        queryset = list_support_webhook_deliveries(filters)
        return paginate_items(self, request, queryset, serialize_support_webhook_delivery)


class InternalSupportWebhookDeliveryDetailView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/support/webhook-deliveries/{delivery_id}."""

    required_internal_permission = "internal.support.read"

    @extend_schema(
        operation_id="v1_internal_support_webhook_deliveries_retrieve",
        tags=["Internal Support"],
        summary="Consulter le diagnostic d'une livraison webhook",
        responses={
            200: InternalSupportWebhookDeliveryResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
            404: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request, delivery_id: uuid.UUID) -> Response:
        """Retourne le détail sûr d'une livraison webhook ou 404."""
        delivery = get_support_webhook_delivery_detail(delivery_id)
        return Response(
            serialize_support_webhook_delivery(delivery),
            status=status.HTTP_200_OK,
        )


class InternalSupportWebhookDeliveryReplayView(BaseInternalAdminAPIView):
    """POST /api/v1/internal/support/webhook-deliveries/{delivery_id}/replay."""

    required_internal_permission = "internal.support.manage"

    @extend_schema(
        operation_id="v1_internal_support_webhook_deliveries_replay",
        tags=["Internal Support"],
        summary="Rejouer une livraison webhook en échec",
        request=InternalSupportWebhookReplaySerializer,
        responses={
            200: InternalSupportWebhookDeliveryResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
            404: InternalAdminErrorResponseSerializer,
            409: InternalAdminErrorResponseSerializer,
        },
    )
    def post(self, request: Request, delivery_id: uuid.UUID) -> Response:
        """Réarme une livraison failed vers pending sous verrou et enfile on_commit."""
        data = validate_serializer_data(InternalSupportWebhookReplaySerializer, request.data)
        delivery = replay_failed_webhook_delivery(
            delivery_id=delivery_id,
            actor_user=request.user,
            reason=data["reason"],
            request_id=extract_request_id(request),
        )
        return Response(
            serialize_support_webhook_delivery(delivery),
            status=status.HTTP_200_OK,
        )


class InternalSupportUsageListView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/support/usage."""

    required_internal_permission = "internal.support.read"

    @extend_schema(
        operation_id="v1_internal_support_usage_list",
        tags=["Internal Support"],
        summary="Consulter les unités UsageRecord en vue support",
        parameters=build_support_usage_parameters(),
        responses={
            200: InternalSupportUsageListResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Retourne les enregistrements UsageRecord filtrés sans PII ni prix."""
        filters = parse_support_usage_filters(request.query_params)
        queryset = list_support_usage_records(filters)
        return paginate_items(self, request, queryset, serialize_support_usage_record)
