"""Tests API Dashboard client (Lot 3) : RBAC, MFA, multi-tenant, exports, sécurité et OpenAPI."""

import csv
import io
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pyotp
import pytest
from django.core.cache import cache
from django.utils import timezone
from rest_framework.test import APIClient

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services import create_api_key
from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog, AuditOutcome
from apps.companies.models import (
    Company,
    CompanyStatus,
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
)
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageVerificationStatus,
)
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.mfa import encrypt_totp_secret, generate_totp_secret
from apps.verifications.models import (
    Verification,
    VerificationComparisonResult,
    VerificationDocument,
    VerificationDocumentSide,
    VerificationDocumentType,
    VerificationMode,
    VerificationStatus,
)

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _clear_throttle_cache() -> Iterator[None]:
    """Isole les compteurs de limitation de débit (login/MFA) entre tests."""
    cache.clear()
    yield
    cache.clear()

_FORBIDDEN_JSON_KEYS = frozenset(
    {
        "last_name",
        "first_names",
        "date_of_birth",
        "document_number",
        "mrz",
        "declared_data",
        "extracted_data",
        "storage_key",
        "sha256",
        "ip_address",
        "user_agent",
        "price",
        "unit_price",
        "amount",
        "currency",
        "tax",
        "cost",
        "total_price",
        "incident_ref",
    }
)


def _create_user(prefix: str, *, password: str = "StrongPass!2026") -> User:
    """Crée un utilisateur actif avec email vérifié."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password=password,
        is_active=True,
        is_email_verified=True,
    )


def _enable_mfa(user: User) -> str:
    """Active TOTP MFA sur l'utilisateur et retourne son secret."""
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )
    return secret


def _login_client(
    user: User,
    *,
    password: str = "StrongPass!2026",
    totp_secret: str | None = None,
) -> APIClient:
    """Authentifie un client par session Django (avec challenge TOTP si fourni)."""
    client = APIClient()
    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": password},
        format="json",
    )
    assert login_resp.status_code == 200
    if totp_secret is not None:
        verify_resp = client.post(
            "/api/v1/auth/mfa/verify",
            {"code": pyotp.TOTP(totp_secret).now()},
            format="json",
        )
        assert verify_resp.status_code == 200
    return client


def _create_company_with_roles(
    prefix: str,
    *,
    status: str = CompanyStatus.ACTIVE,
) -> tuple[Company, dict[str, Role]]:
    """Crée une entreprise et ses rôles système tenant."""
    suffix = uuid.uuid4().hex[:8]
    company = Company.objects.create(
        name=f"Dash API Co {prefix}-{suffix}",
        slug=f"dash-api-{prefix}-{suffix}",
        status=status,
    )
    return company, create_tenant_system_roles(company)


def _create_member_client(
    company: Company,
    role: Role,
    prefix: str,
    *,
    with_mfa: bool = True,
) -> tuple[User, APIClient]:
    """Crée un membre actif rattaché au rôle et retourne son client session."""
    user = _create_user(prefix)
    Membership.objects.create(
        company=company,
        user=user,
        role=role,
        status=MembershipStatus.ACTIVE,
    )
    secret = _enable_mfa(user) if with_mfa else None
    return user, _login_client(user, totp_secret=secret)


def _create_verification_and_usage(
    company: Company,
    owner: User,
    *,
    external_reference: str = "REF-SAFE-001",
    environment: str = APIKeyEnvironment.LIVE,
    occurred_at: datetime | None = None,
) -> tuple[Verification, UsageRecord]:
    """Crée un dossier terminé (avec document) et son UsageRecord associé."""
    ts = occurred_at or timezone.now()
    api_key_id = (
        create_api_key(
            company=company,
            actor=owner,
            name=f"Key-{uuid.uuid4().hex[:6]}",
            environment=environment,
            scope_codes=["verifications:create", "verifications:read", "usage:read"],
        ).api_key.id
        if company.status in (CompanyStatus.ACTIVE, CompanyStatus.SANDBOX)
        else uuid.uuid4()
    )
    verification = Verification.objects.create(
        company=company,
        api_key_id=api_key_id,
        environment=environment,
        mode=VerificationMode.VERIFICATION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        external_reference=external_reference,
        status=VerificationStatus.COMPLETED,
        comparison_result=VerificationComparisonResult.MATCH,
        field_verdicts={
            "last_name": {"status": "match", "reason": "exact_match", "required": True},
        },
        engine_metadata={"is_simulated": True, "engine_name": "simulated"},
        processing_attempts=1,
        processing_started_at=ts,
        created_at=ts,
        completed_at=ts,
        expires_at=ts + timedelta(days=90),
    )
    VerificationDocument.objects.create(
        verification=verification,
        document_side=VerificationDocumentSide.FRONT,
        storage_key=f"private/{company.id}/{verification.id}/front.jpg",
        sha256="a" * 64,
        content_type="image/jpeg",
        size_bytes=1234,
    )
    usage = UsageRecord.objects.create(
        company=company,
        environment=environment,
        verification_id=verification.id,
        api_key_id=api_key_id,
        idempotency_key=f"verification:{verification.id}:terminal",
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        verification_status=UsageVerificationStatus.COMPLETED,
        comparison_result=VerificationComparisonResult.MATCH,
        is_simulated=True,
        units=1,
        billing_status=UsageBillingStatus.PENDING_RULE,
        occurred_at=ts,
        created_at=ts,
    )
    return verification, usage


def _dashboard_urls(company_id: uuid.UUID, verification_id: uuid.UUID) -> list[str]:
    """Retourne les 6 URLs Dashboard client sans slash final."""
    base = f"/api/v1/companies/{company_id}/dashboard"
    return [
        f"{base}/summary",
        f"{base}/verifications",
        f"{base}/verifications/{verification_id}",
        f"{base}/activity",
        f"{base}/exports/verifications",
        f"{base}/exports/usage",
    ]


def _assert_security_headers(response: Any, *, is_export: bool = False) -> None:
    """Vérifie no-store, no-cache et nosniff (+ Content-Disposition sur les exports)."""
    assert response["Cache-Control"] == "no-store"
    assert response["Pragma"] == "no-cache"
    assert response["X-Content-Type-Options"] == "nosniff"
    if is_export:
        assert response["Content-Disposition"].startswith('attachment; filename="sikaid-')


def _assert_no_forbidden_keys(payload: Any) -> None:
    """Vérifie récursivement qu'aucune clé PII/stockage/réseau/tarifaire n'est exposée."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key == "field_verdicts" and isinstance(value, dict):
                for verdict in value.values():
                    assert set(verdict.keys()) == {"status", "reason", "required"}
                continue
            assert key not in _FORBIDDEN_JSON_KEYS, f"Clé interdite exposée : {key}"
            _assert_no_forbidden_keys(value)
    elif isinstance(payload, list):
        for item in payload:
            _assert_no_forbidden_keys(item)


def test_dashboard_rbac_matrix_all_six_routes() -> None:
    """Vérifie Owner/Admin=200, Analyst=403 exports, Viewer/no-MFA/anon=403 partout."""
    company, roles = _create_company_with_roles("rbac")
    owner, owner_client = _create_member_client(company, roles["owner"], "owner")
    _, admin_client = _create_member_client(company, roles["admin"], "admin")
    _, admin_no_mfa = _create_member_client(company, roles["admin"], "admin-nomfa", with_mfa=False)
    _, analyst_client = _create_member_client(company, roles["analyst"], "analyst")
    _, viewer_client = _create_member_client(company, roles["viewer"], "viewer")
    anon_client = APIClient()

    verification, _ = _create_verification_and_usage(company, owner)
    urls = _dashboard_urls(company.id, verification.id)

    for idx, url in enumerate(urls):
        is_export = idx >= 4
        owner_resp = owner_client.get(url)
        assert owner_resp.status_code == 200, f"Owner refusé sur {url}"
        _assert_security_headers(owner_resp, is_export=is_export)

        admin_resp = admin_client.get(url)
        assert admin_resp.status_code == 200, f"Admin refusé sur {url}"
        _assert_security_headers(admin_resp, is_export=is_export)

        analyst_resp = analyst_client.get(url)
        expected_analyst = 403 if is_export else 200
        assert analyst_resp.status_code == expected_analyst, f"Analyst inattendu sur {url}"
        _assert_security_headers(analyst_resp, is_export=(is_export and expected_analyst == 200))

        # Viewer doit être refusé en 403 sur l'intégralité des 6 routes Dashboard.
        viewer_resp = viewer_client.get(url)
        assert viewer_resp.status_code == 403, f"Viewer autorisé à tort sur {url}"
        _assert_security_headers(viewer_resp)

        assert admin_no_mfa.get(url).status_code == 403, f"Admin sans MFA autorisé sur {url}"
        assert anon_client.get(url).status_code == 403, f"Anonyme autorisé sur {url}"


def test_dashboard_tenant_isolation_and_404_on_foreign_verification() -> None:
    """Vérifie 403 sur autre company_id et 404 (jamais 403) sur verification_id étranger."""
    company_a, roles_a = _create_company_with_roles("iso-a")
    company_b, roles_b = _create_company_with_roles("iso-b")
    owner_a, client_a = _create_member_client(company_a, roles_a["owner"], "owner-a")
    owner_b, _ = _create_member_client(company_b, roles_b["owner"], "owner-b")

    verif_b, _ = _create_verification_and_usage(company_b, owner_b)

    for url in _dashboard_urls(company_b.id, verif_b.id):
        resp = client_a.get(url)
        assert resp.status_code == 403
        assert resp.json()["code"] == "TENANT_ACCESS_DENIED"
        _assert_security_headers(resp)

    # Demander un dossier de B sous l'URL de A doit répondre 404 et non 403.
    foreign_detail = client_a.get(
        f"/api/v1/companies/{company_a.id}/dashboard/verifications/{verif_b.id}"
    )
    assert foreign_detail.status_code == 404
    assert foreign_detail.json()["code"] == "VERIFICATION_NOT_FOUND"
    _assert_security_headers(foreign_detail)

    # Un dossier propre à A reste bien accessible en 200 sans storage_key ni sha256.
    verif_a, _ = _create_verification_and_usage(company_a, owner_a)
    detail_a = client_a.get(
        f"/api/v1/companies/{company_a.id}/dashboard/verifications/{verif_a.id}"
    )
    assert detail_a.status_code == 200
    _assert_no_forbidden_keys(detail_a.json())
    assert detail_a.json()["comparison_result"] == "match"
    assert detail_a.json()["is_simulated"] is True


def test_dashboard_company_status_and_read_only_methods() -> None:
    """Vérifie suspended=200, closed=403 et POST/PATCH/DELETE=405 sur toutes les routes."""
    suspended_co, suspended_roles = _create_company_with_roles(
        "susp",
        status=CompanyStatus.SUSPENDED,
    )
    closed_co, closed_roles = _create_company_with_roles(
        "closed",
        status=CompanyStatus.CLOSED,
    )
    owner_s, client_s = _create_member_client(suspended_co, suspended_roles["owner"], "owner-s")
    owner_c, client_c = _create_member_client(closed_co, closed_roles["owner"], "owner-c")
    verif_s, _ = _create_verification_and_usage(
        suspended_co,
        owner_s,
        environment=APIKeyEnvironment.SANDBOX,
    )
    verif_c, _ = _create_verification_and_usage(
        closed_co,
        owner_c,
        environment=APIKeyEnvironment.SANDBOX,
    )

    for url in _dashboard_urls(suspended_co.id, verif_s.id):
        assert client_s.get(url).status_code == 200
        assert client_s.post(url, {}, format="json").status_code == 405
        assert client_s.patch(url, {}, format="json").status_code == 405
        assert client_s.delete(url).status_code == 405

    for url in _dashboard_urls(closed_co.id, verif_c.id):
        assert client_c.get(url).status_code == 403


def test_dashboard_summary_verifications_and_activity_payloads_safe() -> None:
    """Vérifie l'absence de PII/prix/interne et le filtrage des staff même révoqués."""
    company, roles = _create_company_with_roles("payloads")
    owner, client = _create_member_client(company, roles["owner"], "owner-p")
    _create_verification_and_usage(company, owner)

    # Membre du staff interne désormais RÉVOQUÉ : son action ne doit pas remonter au client.
    revoked_staff = _create_user("revoked-staff")
    internal_role = Role.objects.create(
        company=None,
        name="Internal Reviewer Dash Test",
        code=f"internal_dash_{uuid.uuid4().hex[:8]}",
        scope=RBACScope.INTERNAL,
        is_system=True,
    )
    InternalRoleAssignment.objects.create(
        user=revoked_staff,
        role=internal_role,
        status=InternalRoleAssignmentStatus.REVOKED,
        revoked_at=timezone.now(),
    )
    AuditLog.objects.create(
        company_id=company.id,
        actor_type=AuditActorType.USER,
        actor_user_id=revoked_staff.id,
        action=AuditAction.COMPANY_SUSPENDED,
        outcome=AuditOutcome.SUCCESS,
        ip_address="198.51.100.10",
        user_agent="InternalAgent/1.0",
    )
    AuditLog.objects.create(
        company_id=company.id,
        actor_type=AuditActorType.USER,
        actor_user_id=owner.id,
        action=AuditAction.API_KEY_CREATED,
        outcome=AuditOutcome.SUCCESS,
        metadata={"environment": "live", "ip_address": "203.0.113.5", "incident_ref": "INC-1"},
        ip_address="203.0.113.5",
        user_agent="ClientBrowser/1.0",
    )
    AuditLog.objects.create(
        company_id=company.id,
        actor_type=AuditActorType.SYSTEM,
        action=AuditAction.VERIFICATION_COMPLETED,
        outcome=AuditOutcome.SUCCESS,
    )
    AuditLog.objects.create(
        company_id=company.id,
        actor_type=AuditActorType.USER,
        actor_user_id=owner.id,
        action=AuditAction.AUTH_LOGIN,
        outcome=AuditOutcome.SUCCESS,
    )

    summary_resp = client.get(f"/api/v1/companies/{company.id}/dashboard/summary")
    assert summary_resp.status_code == 200
    _assert_security_headers(summary_resp)
    _assert_no_forbidden_keys(summary_resp.json())
    assert summary_resp.json()["timezone"] == "UTC"
    assert summary_resp.json()["verifications"]["totals"]["total"] == 1
    assert summary_resp.json()["usage"]["totals"]["total_units"] == 1
    assert summary_resp.json()["resources"]["active_members"] == 1

    activity_resp = client.get(f"/api/v1/companies/{company.id}/dashboard/activity")
    assert activity_resp.status_code == 200
    _assert_security_headers(activity_resp)
    activity_data = activity_resp.json()
    _assert_no_forbidden_keys(activity_data)
    actions = [row["action"] for row in activity_data["results"]]
    assert "api_key.created" in actions
    assert "verification.completed" in actions
    assert "company.suspended" not in actions
    assert "auth.login" not in actions


def test_dashboard_exports_csv_json_injection_protection_and_errors(monkeypatch: Any) -> None:
    """Teste export_format csv/json, protection CSV injection, AuditLog et rejets 400."""
    company, roles = _create_company_with_roles("exports")
    owner, client = _create_member_client(company, roles["owner"], "owner-e")
    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    _create_verification_and_usage(
        company,
        owner,
        external_reference="  =HYPERLINK('http://evil.invalid','click')",
        occurred_at=now,
    )

    base = f"/api/v1/companies/{company.id}/dashboard"
    csv_resp = client.get(
        f"{base}/exports/verifications",
        {"export_format": "csv", "from": "2026-12-01", "to": "2026-12-31"},
    )
    assert csv_resp.status_code == 200
    assert csv_resp["Content-Type"].startswith("text/csv")
    _assert_security_headers(csv_resp, is_export=True)
    rows = list(csv.DictReader(io.StringIO(csv_resp.content.decode("utf-8"))))
    assert len(rows) == 1
    assert rows[0]["external_reference"].startswith("'  =HYPERLINK")

    json_resp = client.get(
        f"{base}/exports/usage",
        {"export_format": "json", "from": "2026-12-01", "to": "2026-12-31"},
    )
    assert json_resp.status_code == 200
    assert json_resp["Content-Type"].startswith("application/json")
    _assert_security_headers(json_resp, is_export=True)
    _assert_no_forbidden_keys(json_resp.json())
    assert json_resp.json()["row_count"] == 1

    # Les 2 exports réussis doivent être journalisés dans AuditLog.
    assert AuditLog.objects.filter(
        company_id=company.id,
        action=AuditAction.DASHBOARD_REPORT_EXPORTED,
    ).count() == 2

    # Filtres invalides / export_format=xml / plafond dépassé -> 400 sans nouvel AuditLog.
    bad_format = client.get(f"{base}/exports/verifications?export_format=xml")
    assert bad_format.status_code == 400
    assert bad_format.json()["code"] == "INVALID_EXPORT_FORMAT"

    bad_range = client.get(
        f"{base}/summary?granularity=day&from=2025-01-01&to=2026-06-01"
    )
    assert bad_range.status_code == 400
    assert bad_range.json()["code"] == "DASHBOARD_RANGE_TOO_LARGE"

    bad_action = client.get(f"{base}/activity?action=internal.role_assigned")
    assert bad_action.status_code == 400
    assert bad_action.json()["code"] == "INVALID_ACTIVITY_ACTION"

    monkeypatch.setattr("apps.dashboard.services.exports.EXPORT_MAX_ROWS", 0)
    limit_resp = client.get(
        f"{base}/exports/usage",
        {"export_format": "csv", "from": "2026-12-01", "to": "2026-12-31"},
    )
    assert limit_resp.status_code == 400
    assert limit_resp.json()["code"] == "EXPORT_LIMIT_EXCEEDED"
    assert AuditLog.objects.filter(
        company_id=company.id,
        action=AuditAction.DASHBOARD_REPORT_EXPORTED,
    ).count() == 2


def test_dashboard_routes_exposed_in_openapi_without_trailing_slash() -> None:
    """Vérifie que les 6 routes Dashboard figurent dans le schéma OpenAPI sans slash final."""
    client = APIClient()
    resp = client.get("/api/schema/?format=json")
    assert resp.status_code == 200
    paths = resp.json()["paths"]
    expected = (
        "/api/v1/companies/{company_id}/dashboard/summary",
        "/api/v1/companies/{company_id}/dashboard/verifications",
        "/api/v1/companies/{company_id}/dashboard/verifications/{verification_id}",
        "/api/v1/companies/{company_id}/dashboard/activity",
        "/api/v1/companies/{company_id}/dashboard/exports/verifications",
        "/api/v1/companies/{company_id}/dashboard/exports/usage",
    )
    for route in expected:
        assert route in paths, f"Route absente d'OpenAPI : {route}"
        assert f"{route}/" not in paths, f"Slash final détecté : {route}/"
