"""Tests Lot 4 : API consommation Dashboard + B2B, RBAC (Viewer 403), pagination et OpenAPI."""

import uuid
from datetime import UTC, datetime
from typing import Any

import pyotp
import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services import create_api_key
from apps.companies.models import (
    Company,
    CompanyStatus,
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
from apps.verifications.models import VerificationComparisonResult, VerificationDocumentType

_FORBIDDEN_PII_AND_PRICING_KEYS = frozenset(
    {
        "last_name",
        "first_names",
        "date_of_birth",
        "document_number",
        "mrz",
        "declared_data",
        "external_reference",
        "price",
        "unit_price",
        "amount",
        "currency",
        "tax",
        "cost",
        "total_price",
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
    """Active TOTP MFA sur un utilisateur et retourne le secret de test."""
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
    """Authentifie un client session (avec validation TOTP si fournie)."""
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


def _create_company_with_owner(
    prefix: str,
    *,
    status: str = CompanyStatus.ACTIVE,
) -> tuple[Company, User, APIClient]:
    """Crée une entreprise, ses rôles système et un Owner authentifié avec MFA."""
    suffix = uuid.uuid4().hex[:8]
    company = Company.objects.create(
        name=f"Usage API Co {prefix}-{suffix}",
        slug=f"usage-api-{prefix}-{suffix}",
        status=status,
    )
    roles = create_tenant_system_roles(company)
    owner = _create_user(f"owner-{prefix}")
    Membership.objects.create(
        company=company,
        user=owner,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    totp_secret = _enable_mfa(owner)
    return company, owner, _login_client(owner, totp_secret=totp_secret)


def _add_member_client(
    company: Company,
    role_code: str,
    *,
    with_mfa: bool = True,
) -> tuple[User, APIClient]:
    """Ajoute un membre actif pour le rôle système demandé et retourne son client."""
    role = Role.objects.get(company=company, scope=RBACScope.TENANT, code=role_code)
    user = _create_user(role_code)
    Membership.objects.create(
        company=company,
        user=user,
        role=role,
        status=MembershipStatus.ACTIVE,
    )
    totp_secret = _enable_mfa(user) if with_mfa else None
    return user, _login_client(user, totp_secret=totp_secret)


def _seed_usage_record(
    company: Company,
    *,
    occurred_at: datetime,
    environment: str = APIKeyEnvironment.LIVE,
    operation_type: str = UsageOperationType.DOCUMENT_VERIFICATION,
    verification_status: str = UsageVerificationStatus.COMPLETED,
    comparison_result: str = "",
    error_code: str = "",
    is_simulated: bool = False,
    billing_status: str = UsageBillingStatus.COUNTED,
    api_key_id: uuid.UUID | None = None,
) -> UsageRecord:
    """Insère un UsageRecord synthétique valide en UTC."""
    verif_id = uuid.uuid4()
    return UsageRecord.objects.create(
        company=company,
        environment=environment,
        verification_id=verif_id,
        api_key_id=api_key_id or uuid.uuid4(),
        idempotency_key=f"verification:{verif_id}:terminal",
        operation_type=operation_type,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        verification_status=verification_status,
        comparison_result=comparison_result,
        error_code=error_code,
        is_simulated=is_simulated,
        units=1,
        billing_status=billing_status,
        occurred_at=occurred_at,
    )


def _collect_keys(payload: Any) -> set[str]:
    """Collecte récursivement toutes les clés JSON d'une charge utile."""
    keys: set[str] = set()
    if isinstance(payload, dict):
        for key, value in payload.items():
            keys.add(str(key))
            keys.update(_collect_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            keys.update(_collect_keys(item))
    return keys


@pytest.mark.django_db
def test_dashboard_usage_rbac_viewer_forbidden_mfa_and_no_store() -> None:
    """Owner/Admin/Analyst -> 200 ; Viewer -> 403 ; MFA obligatoire et Cache-Control: no-store."""
    company, _, owner_client = _create_company_with_owner("rbac")
    _seed_usage_record(company, occurred_at=datetime(2026, 4, 15, 10, 0, tzinfo=UTC))

    _, admin_client = _add_member_client(company, "admin", with_mfa=True)
    _, admin_no_mfa_client = _add_member_client(company, "admin", with_mfa=False)
    _, analyst_client = _add_member_client(company, "analyst", with_mfa=False)
    _, viewer_client = _add_member_client(company, "viewer", with_mfa=False)

    summary_url = f"/api/v1/companies/{company.id}/usage/summary?from=2026-04-01&to=2026-05-01"
    records_url = f"/api/v1/companies/{company.id}/usage/records"

    # Anonyme rejeté (403).
    assert APIClient().get(summary_url).status_code == 403
    assert APIClient().get(records_url).status_code == 403

    # Admin sans MFA bloquée (403) avec no-store.
    mfa_resp = admin_no_mfa_client.get(summary_url)
    assert mfa_resp.status_code == 403
    assert mfa_resp["Cache-Control"] == "no-store"

    # Viewer strictement refusé en 403 sur les deux endpoints.
    viewer_summary = viewer_client.get(summary_url)
    viewer_records = viewer_client.get(records_url)
    assert viewer_summary.status_code == 403
    assert viewer_records.status_code == 403
    assert viewer_summary["Cache-Control"] == "no-store"
    assert viewer_records["Cache-Control"] == "no-store"

    # Owner, Admin (avec MFA) et Analyst autorisés en lecture (usage.read).
    for client in (owner_client, admin_client, analyst_client):
        s_resp = client.get(summary_url)
        r_resp = client.get(records_url)
        assert s_resp.status_code == 200
        assert r_resp.status_code == 200
        assert s_resp["Cache-Control"] == "no-store"
        assert s_resp["Pragma"] == "no-cache"
        assert r_resp["Cache-Control"] == "no-store"
        assert s_resp.json()["totals"]["total_records"] == 1
        assert r_resp.json()["count"] == 1

    # Lecture seule : mutations HTTP refusées (405).
    assert owner_client.post(summary_url, {}, format="json").status_code == 405
    assert owner_client.delete(records_url).status_code == 405


@pytest.mark.django_db
def test_dashboard_usage_filters_pagination_isolation_and_no_pii() -> None:
    """Vérifie filtres (400 sur invalide), pagination, isolation multi-tenant et zéro PII."""
    company_a, _, client_a = _create_company_with_owner("dash-a")
    company_b, _, _ = _create_company_with_owner("dash-b")

    key_a = uuid.uuid4()
    key_b = uuid.uuid4()
    t1 = datetime(2026, 4, 10, 9, 0, tzinfo=UTC)
    t2 = datetime(2026, 4, 11, 14, 0, tzinfo=UTC)

    _seed_usage_record(
        company_a,
        occurred_at=t1,
        environment=APIKeyEnvironment.LIVE,
        comparison_result=VerificationComparisonResult.MATCH,
        api_key_id=key_a,
    )
    _seed_usage_record(
        company_a,
        occurred_at=t1,
        environment=APIKeyEnvironment.LIVE,
        operation_type=UsageOperationType.DOCUMENT_EXTRACTION,
        api_key_id=key_a,
    )
    _seed_usage_record(
        company_a,
        occurred_at=t2,
        environment=APIKeyEnvironment.LIVE,
        verification_status=UsageVerificationStatus.FAILED,
        error_code="ENGINE_DOWN",
        billing_status=UsageBillingStatus.PENDING_RULE,
        api_key_id=key_a,
    )
    _seed_usage_record(
        company_a,
        occurred_at=t2,
        environment=APIKeyEnvironment.SANDBOX,
        is_simulated=True,
        billing_status=UsageBillingStatus.NOT_COUNTED,
    )
    _seed_usage_record(
        company_a,
        occurred_at=t2,
        environment=APIKeyEnvironment.SANDBOX,
        comparison_result=VerificationComparisonResult.MISMATCH,
        is_simulated=True,
        billing_status=UsageBillingStatus.NOT_COUNTED,
    )
    # Données de l'entreprise B : jamais visibles par A.
    _seed_usage_record(company_b, occurred_at=t1, api_key_id=key_b)

    summary_base = f"/api/v1/companies/{company_a.id}/usage/summary"
    records_base = f"/api/v1/companies/{company_a.id}/usage/records"

    # Résumé filtré sur avril 2026.
    summary_resp = client_a.get(f"{summary_base}?from=2026-04-01&to=2026-05-01&granularity=day")
    assert summary_resp.status_code == 200
    summary_data = summary_resp.json()
    assert summary_data["timezone"] == "UTC"
    assert summary_data["totals"]["total_records"] == 5
    assert summary_data["totals"]["counted_units"] == 2
    assert summary_data["totals"]["pending_rule_units"] == 1
    assert summary_data["totals"]["not_counted_units"] == 2
    assert len(summary_data["timeseries"]) == 2
    assert _collect_keys(summary_data).isdisjoint(_FORBIDDEN_PII_AND_PRICING_KEYS)

    # Pagination bornée sur /usage/records.
    page1 = client_a.get(f"{records_base}?page=1&page_size=2")
    assert page1.status_code == 200
    page1_json = page1.json()
    assert page1_json["count"] == 5
    assert len(page1_json["results"]) == 2
    assert page1_json["next"] is not None
    assert page1_json["previous"] is None
    assert _collect_keys(page1_json).isdisjoint(_FORBIDDEN_PII_AND_PRICING_KEYS)

    page2 = client_a.get(f"{records_base}?page=2&page_size=2")
    assert page2.status_code == 200
    assert len(page2.json()["results"]) == 2
    assert page2.json()["previous"] is not None

    # Filtre api_key_id d'une autre entreprise -> 0 résultat (aucune fuite).
    cross_filter = client_a.get(f"{records_base}?api_key_id={key_b}")
    assert cross_filter.status_code == 200
    assert cross_filter.json()["count"] == 0

    # Appel direct vers company_b sans adhésion -> 403 TENANT_ACCESS_DENIED.
    assert client_a.get(f"/api/v1/companies/{company_b.id}/usage/summary").status_code == 403
    assert client_a.get(f"/api/v1/companies/{company_b.id}/usage/records").status_code == 403

    # Filtres invalides -> 400 structuré (jamais 500).
    invalid_queries = [
        f"{summary_base}?from=invalid-date",
        f"{summary_base}?from=2026-05-02&to=2026-05-01",
        f"{summary_base}?from=2025-01-01&to=2026-01-03&granularity=day",
        f"{summary_base}?granularity=hour",
        f"{records_base}?environment=staging",
        f"{records_base}?billing_status=free",
        f"{records_base}?verification_status=pending",
        f"{records_base}?operation_type=selfie",
        f"{records_base}?document_type=passport",
        f"{records_base}?comparison_result=unknown",
        f"{records_base}?api_key_id=not-a-uuid",
    ]
    for url in invalid_queries:
        bad = client_a.get(url)
        assert bad.status_code == 400, f"Attendu 400 sur {url}, obtenu {bad.status_code}"
        assert "code" in bad.json() and "detail" in bad.json()
        assert bad["Cache-Control"] == "no-store"


@pytest.mark.django_db
def test_b2b_usage_scope_read_only_and_company_environment_isolation() -> None:
    """La surface B2B impose usage:read, lecture seule (405) et cloisonnement (company, env)."""
    company_a, owner_a, session_client_a = _create_company_with_owner("b2b-a")
    company_b, _, _ = _create_company_with_owner("b2b-b")

    when = datetime(2026, 4, 20, 12, 0, tzinfo=UTC)
    rec_a_sandbox = _seed_usage_record(
        company_a,
        occurred_at=when,
        environment=APIKeyEnvironment.SANDBOX,
        billing_status=UsageBillingStatus.NOT_COUNTED,
    )
    rec_a_live = _seed_usage_record(
        company_a,
        occurred_at=when,
        environment=APIKeyEnvironment.LIVE,
        billing_status=UsageBillingStatus.COUNTED,
    )
    _seed_usage_record(company_b, occurred_at=when, environment=APIKeyEnvironment.SANDBOX)

    key_no_scope = create_api_key(
        company=company_a,
        actor=owner_a,
        name="Sans scope usage",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["verifications:read"],
    )
    key_sandbox = create_api_key(
        company=company_a,
        actor=owner_a,
        name="Sandbox usage read",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["usage:read"],
    )
    key_live = create_api_key(
        company=company_a,
        actor=owner_a,
        name="Live usage read",
        environment=APIKeyEnvironment.LIVE,
        scope_codes=["usage:read"],
    )

    anon = APIClient()
    # Sans clé API -> 401 ; session Dashboard seule -> 401 ; clé sans scope -> 403.
    assert anon.get("/api/v1/usage/summary").status_code == 401
    assert anon.get("/api/v1/usage/records").status_code == 401
    assert session_client_a.get("/api/v1/usage/summary").status_code == 401
    assert (
        anon.get(
            "/api/v1/usage/summary",
            HTTP_AUTHORIZATION=f"Api-Key {key_no_scope.raw_key}",
        ).status_code
        == 403
    )

    sb_auth = {"HTTP_AUTHORIZATION": f"Api-Key {key_sandbox.raw_key}"}
    live_auth = {"HTTP_AUTHORIZATION": f"Api-Key {key_live.raw_key}"}

    # Lecture seule stricte sur les deux endpoints B2B -> 405.
    for endpoint in ("/api/v1/usage/summary", "/api/v1/usage/records"):
        assert anon.post(endpoint, {}, format="json", **sb_auth).status_code == 405
        assert anon.patch(endpoint, {}, format="json", **sb_auth).status_code == 405
        assert anon.delete(endpoint, **sb_auth).status_code == 405

    # Clé sandbox : ne voit que company_a + sandbox.
    sb_summary = anon.get("/api/v1/usage/summary?from=2026-04-01&to=2026-05-01", **sb_auth)
    assert sb_summary.status_code == 200
    assert sb_summary["Cache-Control"] == "no-store"
    assert sb_summary.json()["filters"]["environment"] == APIKeyEnvironment.SANDBOX
    assert sb_summary.json()["totals"]["total_records"] == 1
    assert sb_summary.json()["totals"]["not_counted_units"] == 1

    sb_records = anon.get("/api/v1/usage/records", **sb_auth)
    assert sb_records.status_code == 200
    assert [row["id"] for row in sb_records.json()["results"]] == [str(rec_a_sandbox.id)]
    assert _collect_keys(sb_records.json()).isdisjoint(_FORBIDDEN_PII_AND_PRICING_KEYS)

    # Tenter de demander environment=live avec une clé sandbox -> 400.
    assert anon.get("/api/v1/usage/summary?environment=live", **sb_auth).status_code == 400
    assert anon.get("/api/v1/usage/records?environment=live", **sb_auth).status_code == 400
    assert anon.get("/api/v1/usage/records?billing_status=bad", **sb_auth).status_code == 400

    # Clé live : ne voit que company_a + live.
    live_records = anon.get("/api/v1/usage/records", **live_auth)
    assert live_records.status_code == 200
    assert [row["id"] for row in live_records.json()["results"]] == [str(rec_a_live.id)]

    # Pagination sur surface B2B également.
    _seed_usage_record(
        company_a,
        occurred_at=when,
        environment=APIKeyEnvironment.SANDBOX,
        billing_status=UsageBillingStatus.NOT_COUNTED,
    )
    sb_paged = anon.get("/api/v1/usage/records?page=1&page_size=1", **sb_auth)
    assert sb_paged.status_code == 200
    assert sb_paged.json()["count"] == 2
    assert len(sb_paged.json()["results"]) == 1
    assert sb_paged.json()["next"] is not None


@pytest.mark.django_db
def test_usage_company_status_guards_and_openapi_routes() -> None:
    """Entreprise suspendue lisible, clôturée bloquée (403) et schéma OpenAPI exposé."""
    company_susp, _, susp_client = _create_company_with_owner(
        "susp",
        status=CompanyStatus.SUSPENDED,
    )
    company_closed, _, closed_client = _create_company_with_owner(
        "closed",
        status=CompanyStatus.CLOSED,
    )

    assert susp_client.get(f"/api/v1/companies/{company_susp.id}/usage/summary").status_code == 200
    assert closed_client.get(
        f"/api/v1/companies/{company_closed.id}/usage/summary"
    ).status_code == 403

    schema_resp = APIClient().get("/api/schema/?format=json")
    assert schema_resp.status_code == 200
    paths = schema_resp.json()["paths"]
    assert "/api/v1/companies/{company_id}/usage/summary" in paths
    assert "/api/v1/companies/{company_id}/usage/records" in paths
    assert "/api/v1/usage/summary" in paths
    assert "/api/v1/usage/records" in paths
