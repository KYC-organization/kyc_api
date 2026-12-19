"""Thin HTTP views for shared platform endpoints."""

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.common.serializers import HealthResponseSerializer
from apps.common.services import build_health_payload, check_database_connection


class HealthCheckView(APIView):
    """Return service liveness and database readiness without exposing secrets."""

    authentication_classes: list = []
    permission_classes = [AllowAny]

    @extend_schema(
        tags=["System"],
        summary="Check API and database health",
        responses={
            200: HealthResponseSerializer,
            503: HealthResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Handle GET /api/v1/health requests."""
        database_ok = check_database_connection()
        payload = build_health_payload(database_ok=database_ok)
        http_status = status.HTTP_200_OK if database_ok else status.HTTP_503_SERVICE_UNAVAILABLE
        return Response(payload, status=http_status)
