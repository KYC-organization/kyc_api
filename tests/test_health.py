"""Tests pour l'endpoint /api/v1/health, les services de santé et le schéma OpenAPI."""

from pathlib import Path
from unittest.mock import patch

import pyotp
import pytest
from django.core.management import call_command
from django.db import DatabaseError
from django.test import override_settings
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from apps.common.services import build_health_payload, check_database_connection
from apps.companies.models import (
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    RBACScope,
    Role,
)
from apps.companies.services.seed import seed_rbac_reference_data
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.mfa import encrypt_totp_secret, generate_totp_secret
from config.settings import base as base_settings
from config.settings import dev as dev_settings
from config.settings import test as test_settings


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
    """GET /api/docs/ et /api/redoc/ servent la documentation en mode dev/test."""
    assert api_client.get("/api/docs/").status_code == status.HTTP_200_OK
    assert api_client.get("/api/redoc/").status_code == status.HTTP_200_OK


def test_openapi_schema_validates_with_zero_warnings_and_errors(
    api_client,
    tmp_path: Path,
) -> None:
    """spectacular --validate --fail-on-warn réussit sans aucun warning ni erreur."""
    output_path = tmp_path / "openapi.yaml"
    call_command(
        "spectacular",
        validate=True,
        fail_on_warn=True,
        file=str(output_path),
    )
    assert output_path.is_file()

    response = api_client.get("/api/schema/", HTTP_ACCEPT="application/vnd.oai.openapi+json")
    assert response.status_code == status.HTTP_200_OK

    schema = response.data
    security_schemes = schema["components"]["securitySchemes"]
    assert "ApiKeyAuth" in security_schemes
    assert "PreAuthCookieAuth" in security_schemes

    expected_paths = {
        "/api/v1/auth/me",
        "/api/v1/internal/me",
        "/api/v1/companies/{company_id}/api-keys/{api_key_id}/revoke",
        "/api/v1/companies/{company_id}/invitations/{invitation_id}/revoke",
        "/api/v1/companies/{company_id}/close",
        "/api/v1/internal/staff/{user_id}/reactivate",
        "/api/v1/internal/applications/{application_id}/approve-onboarding",
        "/api/v1/internal/applications/{application_id}/approve-production",
        "/api/v1/internal/companies/{company_id}/close",
    }
    assert expected_paths.issubset(set(schema["paths"].keys()))

    schemas = schema["components"]["schemas"]
    assert "closed_at" in schemas["CompanyCloseResponse"]["properties"]
    assert "WebhookDeliveryStatusEnum" in schemas
    assert "WebhookEventTypeEnum" in schemas
    assert "StatusBccEnum" not in schemas


@override_settings(OPENAPI_DOCS_ENABLED=False)
def test_openapi_docs_disabled_returns_404(api_client) -> None:
    """Lorsque OPENAPI_DOCS_ENABLED=False, schema, swagger et redoc retournent 404."""
    assert api_client.get("/api/schema/").status_code == status.HTTP_404_NOT_FOUND
    assert api_client.get("/api/docs/").status_code == status.HTTP_404_NOT_FOUND
    assert api_client.get("/api/redoc/").status_code == status.HTTP_404_NOT_FOUND


def _attach_valid_session_timeouts(client: APIClient, user: User) -> None:
    """Authentifie le client avec des bornes de session valides pour SessionTimeoutMiddleware."""
    now_ts = int(timezone.now().timestamp())
    client.force_login(user)
    session = client.session
    session["session_absolute_expires_at"] = now_ts + 3600
    session["last_activity_at"] = now_ts
    session.save()


def _create_internal_user_with_session(
    email: str,
    *,
    assignment_status: str = InternalRoleAssignmentStatus.ACTIVE,
    with_mfa_session: bool = True,
) -> APIClient:
    """Crée un compte staff interne et une session authentifiée pour tester la garde OpenAPI."""
    seed_rbac_reference_data()
    user = User.objects.create_user(
        email=email,
        password="Strong-Password-123!",
        is_email_verified=True,
        is_internal_staff=True,
    )
    role = Role.objects.get(
        company__isnull=True,
        scope=RBACScope.INTERNAL,
        code="internal_support",
    )
    InternalRoleAssignment.objects.create(
        user=user,
        role=role,
        status=assignment_status,
        suspended_at=(
            timezone.now()
            if assignment_status == InternalRoleAssignmentStatus.SUSPENDED
            else None
        ),
    )
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )

    client = APIClient()
    if with_mfa_session:
        login_resp = client.post(
            "/api/v1/auth/login",
            {"email": email, "password": "Strong-Password-123!"},
            format="json",
        )
        assert login_resp.status_code == status.HTTP_200_OK
        mfa_resp = client.post(
            "/api/v1/auth/mfa/verify",
            {"code": pyotp.TOTP(secret).now()},
            format="json",
        )
        assert mfa_resp.status_code == status.HTTP_200_OK
    else:
        _attach_valid_session_timeouts(client, user)
    return client


@pytest.mark.django_db
@override_settings(OPENAPI_DOCS_ENABLED=True, OPENAPI_REQUIRE_INTERNAL_STAFF=True)
def test_openapi_docs_require_active_internal_staff_with_mfa(api_client) -> None:
    """Si activée avec garde prod, la doc OpenAPI exige un staff interne actif + MFA."""
    # Anonyme -> 403
    assert api_client.get("/api/schema/").status_code == status.HTTP_403_FORBIDDEN
    assert api_client.get("/api/docs/").status_code == status.HTTP_403_FORBIDDEN

    # Utilisateur client ordinaire authentifié -> 403
    regular_user = User.objects.create_user(
        email="client-openapi@example.tg",
        password="Strong-Password-123!",
        is_email_verified=True,
    )
    client_regular = APIClient()
    _attach_valid_session_timeouts(client_regular, regular_user)
    assert client_regular.get("/api/schema/").status_code == status.HTTP_403_FORBIDDEN

    # Staff interne sans MFA vérifiée en session -> 403
    client_no_mfa = _create_internal_user_with_session(
        "staff-nomfa@sikaid.tg",
        with_mfa_session=False,
    )
    assert client_no_mfa.get("/api/schema/").status_code == status.HTTP_403_FORBIDDEN

    # Staff interne suspendu (avec MFA valide) -> 403
    client_suspended = _create_internal_user_with_session(
        "staff-susp@sikaid.tg",
        assignment_status=InternalRoleAssignmentStatus.SUSPENDED,
        with_mfa_session=True,
    )
    assert client_suspended.get("/api/schema/").status_code == status.HTTP_403_FORBIDDEN

    # Staff interne actif avec MFA vérifiée -> 200 + Cache-Control: no-store
    client_ok = _create_internal_user_with_session("staff-ok@sikaid.tg", with_mfa_session=True)
    for url in ("/api/schema/", "/api/docs/", "/api/redoc/"):
        resp = client_ok.get(url)
        assert resp.status_code == status.HTTP_200_OK
        assert resp["Cache-Control"] == "no-store"


def test_openapi_docs_defaults_by_settings_module() -> None:
    """Vérifie que dev/test activent OpenAPI alors que base/prod la ferment par défaut."""
    assert base_settings.OPENAPI_DOCS_ENABLED is False
    assert base_settings.OPENAPI_REQUIRE_INTERNAL_STAFF is True
    assert dev_settings.OPENAPI_DOCS_ENABLED is True
    assert dev_settings.OPENAPI_REQUIRE_INTERNAL_STAFF is False
    assert test_settings.OPENAPI_DOCS_ENABLED is True
    assert test_settings.OPENAPI_REQUIRE_INTERNAL_STAFF is False
