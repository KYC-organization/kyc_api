"""Vue API interne de consultation globale du journal d'audit."""

from drf_spectacular.utils import extend_schema
from rest_framework.request import Request
from rest_framework.response import Response

from apps.internal_admin.openapi import build_audit_parameters
from apps.internal_admin.serializers import (
    InternalAdminErrorResponseSerializer,
    InternalAuditLogListResponseSerializer,
)
from apps.internal_admin.services.audit import (
    list_internal_audit_logs,
    parse_audit_filters,
    serialize_internal_audit_entry,
)
from apps.internal_admin.views_helpers import BaseInternalAdminAPIView, paginate_items


class InternalAuditLogListView(BaseInternalAdminAPIView):
    """GET /api/v1/internal/audit-logs — consultation globale sans IP ni User-Agent."""

    required_internal_permission = "internal.audit.read"

    @extend_schema(
        operation_id="v1_internal_audit_logs_list",
        tags=["Internal Admin"],
        summary="Consulter le journal d'audit global SikaID",
        parameters=build_audit_parameters(),
        responses={
            200: InternalAuditLogListResponseSerializer,
            400: InternalAdminErrorResponseSerializer,
            403: InternalAdminErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Retourne la liste paginée d'événements AuditLog sans ip_address ni user_agent."""
        filters = parse_audit_filters(request.query_params)
        queryset = list_internal_audit_logs(filters)
        return paginate_items(self, request, queryset, serialize_internal_audit_entry)
