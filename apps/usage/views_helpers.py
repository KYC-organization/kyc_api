"""Helpers HTTP et OpenAPI partagés pour les vues de consommation Dashboard et B2B."""

from typing import Any

from drf_spectacular.utils import OpenApiParameter, OpenApiTypes
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.api_keys.models import APIKeyEnvironment
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecordQuerySet,
    UsageVerificationStatus,
)
from apps.usage.pagination import UsagePagination
from apps.usage.serializers import UsageRecordSerializer
from apps.usage.services.queries import USAGE_ALLOWED_GRANULARITIES
from apps.verifications.models import VerificationComparisonResult, VerificationDocumentType


def apply_no_store_headers(response: Response) -> Response:
    """Applique les en-têtes anti-cache stricts sur toutes les réponses de consommation."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response


def paginate_usage_records(
    view: APIView,
    request: Request,
    queryset: UsageRecordQuerySet,
) -> Response:
    """Pagine et sérialise les UsageRecord sans aucune PII ni donnée financière."""
    paginator = UsagePagination()
    page = paginator.paginate_queryset(queryset, request, view=view)
    serializer = UsageRecordSerializer(page, many=True)
    return paginator.get_paginated_response(serializer.data)


def _build_period_parameters() -> list[OpenApiParameter]:
    """Déclare les bornes temporelles OpenAPI ``[from, to)`` normalisées en UTC."""
    return [
        OpenApiParameter(
            name="from",
            type=OpenApiTypes.STR,
            required=False,
            description="Borne de début inclusive en UTC (YYYY-MM-DD ou ISO-8601).",
        ),
        OpenApiParameter(
            name="to",
            type=OpenApiTypes.STR,
            required=False,
            description="Borne de fin exclusive en UTC (YYYY-MM-DD ou ISO-8601).",
        ),
    ]


def _build_dimension_parameters(*, include_environment: bool) -> list[OpenApiParameter]:
    """Déclare les filtres métier énumérés et UUID pour les endpoints de consommation."""
    enum_specs: list[tuple[str, list[str]]] = [
        ("verification_status", list(UsageVerificationStatus.values)),
        ("billing_status", list(UsageBillingStatus.values)),
        ("operation_type", list(UsageOperationType.values)),
        ("document_type", list(VerificationDocumentType.values)),
        ("comparison_result", list(VerificationComparisonResult.values)),
    ]
    if include_environment:
        enum_specs.insert(0, ("environment", list(APIKeyEnvironment.values)))

    params = [
        OpenApiParameter(name=name, type=OpenApiTypes.STR, enum=choices, required=False)
        for name, choices in enum_specs
    ]
    params.append(OpenApiParameter(name="api_key_id", type=OpenApiTypes.UUID, required=False))
    return params


def _build_common_filter_parameters(*, include_environment: bool) -> list[OpenApiParameter]:
    """Assemble la liste OpenAPI des filtres communs de période et dimensions."""
    return [
        *_build_period_parameters(),
        *_build_dimension_parameters(include_environment=include_environment),
    ]


def build_usage_summary_parameters(*, include_environment: bool) -> list[OpenApiParameter]:
    """Construit la liste OpenAPI des paramètres pour GET .../usage/summary."""
    params = _build_common_filter_parameters(include_environment=include_environment)
    params.append(
        OpenApiParameter(
            name="granularity",
            type=OpenApiTypes.STR,
            enum=list(USAGE_ALLOWED_GRANULARITIES),
            required=False,
            description="Granularité de série temporelle en UTC (day par défaut, max 366 jours).",
        )
    )
    return params


def build_usage_records_parameters(*, include_environment: bool) -> list[OpenApiParameter]:
    """Construit la liste OpenAPI des paramètres pour GET .../usage/records."""
    params = _build_common_filter_parameters(include_environment=include_environment)
    params.extend(
        [
            OpenApiParameter(name="page", type=OpenApiTypes.INT, required=False),
            OpenApiParameter(name="page_size", type=OpenApiTypes.INT, required=False),
        ]
    )
    return params


def extract_query_mapping(request: Request) -> dict[str, Any]:
    """Extrait les paramètres de requête sous forme de mapping plat typé."""
    return {key: request.query_params.get(key) for key in request.query_params}
