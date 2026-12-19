"""Tests for the /api/v1/health endpoint, health services, and OpenAPI schema."""

from unittest.mock import patch

import pytest
from django.db import DatabaseError
from rest_framework import status

from apps.common.services import build_health_payload, check_database_connection


def test_build_health_payload_when_database_is_healthy() -> None:
    """Healthy DB state produces status=ok and database=ok."""
    payload = build_health_payload(database_ok=True)

    assert payload["status"] == "ok"
    assert payload["service"] == "sikaid-api"
    assert payload["checks"] == {"database": "ok"}


def test_build_health_payload_when_database_fails() -> None:
    """Unhealthy DB state produces status=degraded and database=error."""
    payload = build_health_payload(database_ok=False)

    assert payload["status"] == "degraded"
    assert payload["checks"] == {"database": "error"}


def test_check_database_connection_returns_false_on_database_error() -> None:
    """Database errors are caught cleanly and reported as False."""
    with patch("apps.common.services.connection.cursor", side_effect=DatabaseError("db down")):
        assert check_database_connection() is False


@pytest.mark.django_db
def test_health_endpoint_returns_200_when_database_is_available(api_client) -> None:
    """GET /api/v1/health returns HTTP 200 with structured status payload."""
    response = api_client.get("/api/v1/health")

    assert response.status_code == status.HTTP_200_OK
    assert response.data["status"] == "ok"
    assert response.data["service"] == "sikaid-api"
    assert response.data["checks"]["database"] == "ok"
    assert "version" in response.data


def test_health_endpoint_returns_503_when_database_is_unavailable(api_client) -> None:
    """GET /api/v1/health returns HTTP 503 when database check fails."""
    with patch("apps.common.views.check_database_connection", return_value=False):
        response = api_client.get("/api/v1/health")

    assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    assert response.data["status"] == "degraded"
    assert response.data["checks"]["database"] == "error"


def test_openapi_schema_exposes_health_endpoint(api_client) -> None:
    """GET /api/schema/ generates a valid OpenAPI document including /api/v1/health."""
    response = api_client.get("/api/schema/", HTTP_ACCEPT="application/vnd.oai.openapi+json")

    assert response.status_code == status.HTTP_200_OK
    assert "/api/v1/health" in response.data["paths"]


def test_swagger_ui_endpoint_is_accessible(api_client) -> None:
    """GET /api/docs/ serves the Swagger UI page."""
    response = api_client.get("/api/docs/")

    assert response.status_code == status.HTTP_200_OK
