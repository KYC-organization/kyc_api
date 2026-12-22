"""Tests pour l'endpoint /api/v1/health, les services de santé et le schéma OpenAPI."""

from unittest.mock import patch

import pytest
from django.db import DatabaseError
from rest_framework import status

from apps.common.services import build_health_payload, check_database_connection


def test_build_health_payload_when_database_is_healthy() -> None:
    """Un état sain de la base produit status=ok et database=ok."""
    payload = build_health_payload(database_ok=True)

    assert payload["status"] == "ok"
    assert payload["service"] == "sikaid-api"
    assert payload["checks"] == {"database": "ok"}


def test_build_health_payload_when_database_fails() -> None:
    """Un état dégradé de la base produit status=degraded et database=error."""
    payload = build_health_payload(database_ok=False)

    assert payload["status"] == "degraded"
    assert payload["checks"] == {"database": "error"}


def test_check_database_connection_returns_false_on_database_error() -> None:
    """Les erreurs de base de données sont interceptées proprement et renvoient False."""
    with patch("apps.common.services.connection.cursor", side_effect=DatabaseError("db down")):
        assert check_database_connection() is False


@pytest.mark.django_db
def test_health_endpoint_returns_200_when_database_is_available(api_client) -> None:
    """GET /api/v1/health retourne HTTP 200 avec une charge utile de statut structurée."""
    response = api_client.get("/api/v1/health")

    assert response.status_code == status.HTTP_200_OK
    assert response.data["status"] == "ok"
    assert response.data["service"] == "sikaid-api"
    assert response.data["checks"]["database"] == "ok"
    assert "version" in response.data


def test_health_endpoint_returns_503_when_database_is_unavailable(api_client) -> None:
    """GET /api/v1/health retourne HTTP 503 lorsque le contrôle de la base échoue."""
    with patch("apps.common.views.check_database_connection", return_value=False):
        response = api_client.get("/api/v1/health")

    assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    assert response.data["status"] == "degraded"
    assert response.data["checks"]["database"] == "error"


def test_openapi_schema_exposes_health_endpoint(api_client) -> None:
    """GET /api/schema/ génère un document OpenAPI valide incluant /api/v1/health."""
    response = api_client.get("/api/schema/", HTTP_ACCEPT="application/vnd.oai.openapi+json")

    assert response.status_code == status.HTTP_200_OK
    assert "/api/v1/health" in response.data["paths"]


def test_swagger_ui_endpoint_is_accessible(api_client) -> None:
    """GET /api/docs/ sert la page Swagger UI."""
    response = api_client.get("/api/docs/")

    assert response.status_code == status.HTTP_200_OK
