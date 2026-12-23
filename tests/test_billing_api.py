"""Tests API Phase 9 (Lot 3) : surface client lecture seule, surface interne, RBAC, MFA et CSRF."""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pyotp
import pytest
from django.core.cache import cache
from django.utils import timezone
from rest_framework.test import APIClient

from apps.api_keys.models import APIKeyEnvironment
from apps.billing.models import PaymentMethod
from apps.billing.services import (
    add_plan_rate,
    assign_company_plan,
    create_invoice_draft,
    create_pricing_plan,
    issue_invoice,
)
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

pytestmark = pytest.mark.django_db
_PASSWORD = "StrongBillingPass!2026"


@pytest.fixture(autouse=True)
def _clear_throttle_cache() -> Iterator[None]:
    """Isole les compteurs de limitation de débit (login/MFA) entre tests."""
    cache.clear()
    yield
    cache.clear()


def _create_user(prefix: str, *, is_internal_staff: bool = False) -> User:
    """Crée un utilisateur actif avec email vérifié."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@example.invalid",
        password=_PASSWORD,
        is_active=True,
        is_email_verified=True,
        is_internal_staff=is_internal_staff,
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
    totp_secret: str | None = None,
    enforce_csrf: bool = False,
) -> APIClient:
    """Ouvre une session Django authentifiée (avec TOTP si fourni)."""
    client = APIClient(enforce_csrf_checks=enforce_csrf)
    if enforce_csrf:
        csrf_resp = client.get("/api/v1/auth/csrf")
        csrf_token = csrf_resp.cookies["csrftoken"].value
        headers = {"HTTP_X_CSRFTOKEN": csrf_token}
    else:
        headers = {}
    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": _PASSWORD},
        format="json",
        **headers,
    )
    assert login_resp.status_code == 200
    if totp_secret is not None:
        mfa_resp = client.post(
            "/api/v1/auth/mfa/verify",
            {"code": pyotp.TOTP(totp_secret).now()},
            format="json",
            **headers,
        )
        assert mfa_resp.status_code == 200
    return client


def _create_company(prefix: str) -> tuple[Company, dict[str, Role]]:
    """Crée une entreprise active et ses rôles système tenant."""
    token = uuid.uuid4().hex[:8]
    company = Company.objects.create(
        name=f"Billing API {prefix}-{token}",
        slug=f"billing-api-{prefix}-{token}",
        status=CompanyStatus.ACTIVE,
    )
    return company, create_tenant_system_roles(company)


def _attach_member(company: Company, user: User, role: Role) -> Membership:
    """Rattache un utilisateur actif à une entreprise avec un rôle donné."""
    return Membership.objects.create(
        company=company,
        user=user,
        role=role,
        status=MembershipStatus.ACTIVE,
    )


def _attach_internal_role(user: User, role_code: str) -> InternalRoleAssignment:
    """Attribue un rôle interne actif à un membre du staff."""
    role = Role.objects.get(company__isnull=True, scope=RBACScope.INTERNAL, code=role_code)
    return InternalRoleAssignment.objects.create(
        user=user,
        role=role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )


def _create_usage(
    company: Company,
    *,
    occurred_at: datetime,
    environment: str = APIKeyEnvironment.LIVE,
    is_simulated: bool = False,
    units: int = 1,
) -> UsageRecord:
    """Crée un UsageRecord facturable ou à exclure selon environment/is_simulated."""
    return UsageRecord.objects.create(
        company=company,
        environment=environment,
        verification_id=uuid.uuid4(),
        api_key_id=uuid.uuid4(),
        idempotency_key=f"api-idem-{uuid.uuid4().hex}",
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        country="TG",
        verification_status=UsageVerificationStatus.COMPLETED,
        comparison_result="match",
        is_simulated=is_simulated,
        units=units,
        billing_status=UsageBillingStatus.COUNTED,
        occurred_at=occurred_at,
    )


def _assert_security_headers(response: Any) -> None:
    """Vérifie la présence systématique de no-store, no-cache et nosniff."""
    assert response["Cache-Control"] == "no-store"
    assert response["Pragma"] == "no-cache"
    assert response["X-Content-Type-Options"] == "nosniff"


def _setup_billed_company(prefix: str) -> dict[str, Any]:
    """Prépare entreprise, plan XOF, tarif, trafic live+sandbox, brouillon et facture émise."""
    company, roles = _create_company(prefix)
    start_past = datetime(2026, 1, 1, tzinfo=UTC)
    end_past = datetime(2026, 2, 1, tzinfo=UTC)
    start_draft = datetime(2026, 2, 1, tzinfo=UTC)
    end_draft = datetime(2026, 3, 1, tzinfo=UTC)

    plan = create_pricing_plan(
        code=f"std-{uuid.uuid4().hex[:6]}",
        name="Standard XOF",
        tax_rate_percent=Decimal("18.00"),
    )
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("100.00"),
        effective_from=start_past,
    )
    assign_company_plan(company=company, plan=plan, effective_from=start_past)

    _create_usage(company, occurred_at=start_past + timedelta(days=2), units=5)
    _create_usage(
        company,
        occurred_at=start_past + timedelta(days=3),
        environment=APIKeyEnvironment.SANDBOX,
        units=50,
    )
    _create_usage(
        company,
        occurred_at=start_past + timedelta(days=4),
        is_simulated=True,
        units=10,
    )

    draft_to_issue = create_invoice_draft(
        company=company,
        period_start=start_past,
        period_end=end_past,
    )
    issued = issue_invoice(
        invoice=draft_to_issue,
        issued_at=datetime(2026, 2, 2, tzinfo=UTC),
    )

    _create_usage(company, occurred_at=start_draft + timedelta(days=2), units=2)
    draft_hidden = create_invoice_draft(
        company=company,
        period_start=start_draft,
        period_end=end_draft,
    )
    return {
        "company": company,
        "roles": roles,
        "plan": plan,
        "issued": issued,
        "draft": draft_hidden,
        "start_past": start_past,
        "end_past": end_past,
    }


def test_client_billing_rbac_mfa_and_draft_masking() -> None:
    """Owner/Admin=200, Analyst/Viewer/no-MFA/anon=403, drafts strictement masqués côté client."""
    ctx = _setup_billed_company("rbac")
    company = ctx["company"]
    roles = ctx["roles"]
    issued = ctx["issued"]
    draft = ctx["draft"]

    stmt_query = f"?from={ctx['start_past'].isoformat()}&to={ctx['end_past'].isoformat()}".replace(
        "+", "%2B"
    )
    client_urls = [
        f"/api/v1/companies/{company.id}/billing/plan",
        f"/api/v1/companies/{company.id}/billing/statement{stmt_query}",
        f"/api/v1/companies/{company.id}/billing/invoices",
        f"/api/v1/companies/{company.id}/billing/invoices/{issued.id}",
    ]

    # Anonyme -> 403 sur toutes les routes.
    anon = APIClient()
    for url in client_urls:
        resp = anon.get(url)
        assert resp.status_code == 403
        _assert_security_headers(resp)

    # Owner et Admin avec MFA -> 200.
    for role_code in ("owner", "admin"):
        user = _create_user(role_code)
        secret = _enable_mfa(user)
        _attach_member(company, user, roles[role_code])
        client = _login_client(user, totp_secret=secret)

        for url in client_urls:
            resp = client.get(url)
            assert resp.status_code == 200, f"{role_code} devrait avoir 200 sur {url}"
            _assert_security_headers(resp)

        # Le relevé exclut sandbox et simulé, montants sérialisés en chaîne.
        stmt_resp = client.get(client_urls[1])
        assert stmt_resp.data["billable_units"] == 5
        assert stmt_resp.data["subtotal_amount"] == "500.00"
        assert stmt_resp.data["total_amount"] == "590.00"

        # Brouillon strictement absent de la liste, même avec ?status=draft, et 404 en détail.
        list_resp = client.get(f"/api/v1/companies/{company.id}/billing/invoices")
        ids = {item["id"] for item in list_resp.data["results"]}
        assert str(issued.id) in ids
        assert str(draft.id) not in ids

        draft_filter_resp = client.get(
            f"/api/v1/companies/{company.id}/billing/invoices?status=draft"
        )
        assert draft_filter_resp.status_code == 200
        assert draft_filter_resp.data["results"] == []

        draft_detail_resp = client.get(
            f"/api/v1/companies/{company.id}/billing/invoices/{draft.id}"
        )
        assert draft_detail_resp.status_code == 404
        _assert_security_headers(draft_detail_resp)

    # Analyst et Viewer avec MFA -> 403 sur les 4 routes.
    for role_code in ("analyst", "viewer"):
        user = _create_user(role_code)
        secret = _enable_mfa(user)
        _attach_member(company, user, roles[role_code])
        client = _login_client(user, totp_secret=secret)
        for url in client_urls:
            resp = client.get(url)
            assert resp.status_code == 403, f"{role_code} doit être refusé sur {url}"
            _assert_security_headers(resp)

    # Admin sans MFA -> 403 sur les 4 routes.
    admin_no_mfa = _create_user("admin-nomfa")
    _attach_member(company, admin_no_mfa, roles["admin"])
    no_mfa_client = _login_client(admin_no_mfa)
    for url in client_urls:
        resp = no_mfa_client.get(url)
        assert resp.status_code == 403
        _assert_security_headers(resp)


def test_client_isolation_and_read_only_methods() -> None:
    """Autre company_id -> 403, invoice_id étranger -> 404, mutations client -> 405."""
    ctx_a = _setup_billed_company("iso-a")
    ctx_b = _setup_billed_company("iso-b")
    owner_a = _create_user("owner-iso-a")
    secret_a = _enable_mfa(owner_a)
    _attach_member(ctx_a["company"], owner_a, ctx_a["roles"]["owner"])
    client = _login_client(owner_a, totp_secret=secret_a)

    # Autre entreprise -> 403 TENANT_ACCESS_DENIED.
    cross_tenant = client.get(f"/api/v1/companies/{ctx_b['company'].id}/billing/invoices")
    assert cross_tenant.status_code == 403
    assert cross_tenant.data["code"] == "TENANT_ACCESS_DENIED"
    _assert_security_headers(cross_tenant)

    # invoice_id de B demandé sous company_id de A -> 404 (jamais 403).
    cross_invoice = client.get(
        f"/api/v1/companies/{ctx_a['company'].id}/billing/invoices/{ctx_b['issued'].id}"
    )
    assert cross_invoice.status_code == 404
    _assert_security_headers(cross_invoice)

    # Mutations interdites (405 Method Not Allowed) côté client.
    base_url = f"/api/v1/companies/{ctx_a['company'].id}/billing"
    assert client.post(f"{base_url}/plan", {}, format="json").status_code == 405
    assert client.patch(f"{base_url}/statement", {}, format="json").status_code == 405
    assert client.delete(f"{base_url}/invoices").status_code == 405
    assert (
        client.post(f"{base_url}/invoices/{ctx_a['issued'].id}", {}, format="json").status_code
        == 405
    )


def test_internal_billing_full_lifecycle_and_rbac_matrix() -> None:
    """Super admin gère le cycle complet ; support, compliance et Owner tenant refusés en 403."""
    company, roles = _create_company("internal")
    super_admin = _create_user("super", is_internal_staff=True)
    super_secret = _enable_mfa(super_admin)
    _attach_internal_role(super_admin, "internal_super_admin")
    admin_client = _login_client(super_admin, totp_secret=super_secret)

    # 1. Créer plan tarifaire.
    plan_resp = admin_client.post(
        "/api/v1/internal/billing/plans",
        {
            "code": f"corp-{uuid.uuid4().hex[:6]}",
            "name": "Corporate XOF",
            "currency": "XOF",
            "tax_rate_percent": "18.00",
            "bill_failed_requests": False,
        },
        format="json",
    )
    assert plan_resp.status_code == 201
    _assert_security_headers(plan_resp)
    plan_id = plan_resp.data["id"]

    # 2. Ajouter tarif.
    start = datetime(2026, 9, 1, tzinfo=UTC)
    end = datetime(2026, 10, 1, tzinfo=UTC)
    rate_resp = admin_client.post(
        f"/api/v1/internal/billing/plans/{plan_id}/rates",
        {
            "operation_type": UsageOperationType.DOCUMENT_VERIFICATION,
            "document_type": "national_id",
            "unit_price": "100.00",
            "tier_min": 1,
            "effective_from": start.isoformat(),
        },
        format="json",
    )
    assert rate_resp.status_code == 201

    # 3. Assigner le plan à l'entreprise.
    assign_resp = admin_client.post(
        f"/api/v1/internal/billing/companies/{company.id}/assignments",
        {
            "plan_id": plan_id,
            "effective_from": start.isoformat(),
        },
        format="json",
    )
    assert assign_resp.status_code == 201

    # Trafic live facturable : 10 unités * 100 = 1000 HT + 180 TVA = 1180 TTC.
    _create_usage(company, occurred_at=start + timedelta(days=2), units=10)

    # 4. Créer brouillon (visible en interne) et vérifier conflit 409 sur doublon de période.
    draft_resp = admin_client.post(
        "/api/v1/internal/billing/invoices/draft",
        {
            "company_id": str(company.id),
            "period_start": start.isoformat(),
            "period_end": end.isoformat(),
        },
        format="json",
    )
    assert draft_resp.status_code == 201
    invoice_id = draft_resp.data["id"]
    assert draft_resp.data["status"] == "draft"
    assert draft_resp.data["invoice_number"] is None
    assert draft_resp.data["total_amount"] == "1180.00"

    dup_resp = admin_client.post(
        "/api/v1/internal/billing/invoices/draft",
        {
            "company_id": str(company.id),
            "period_start": start.isoformat(),
            "period_end": end.isoformat(),
        },
        format="json",
    )
    assert dup_resp.status_code == 409
    assert dup_resp.data["code"] == "INVOICE_PERIOD_EXISTS"

    # Le brouillon est lisible côté interne.
    detail_resp = admin_client.get(f"/api/v1/internal/billing/invoices/{invoice_id}")
    assert detail_resp.status_code == 200
    assert detail_resp.data["status"] == "draft"

    # 5. Émettre la facture.
    issue_resp = admin_client.post(
        f"/api/v1/internal/billing/invoices/{invoice_id}/issue",
        {"due_days": 30},
        format="json",
    )
    assert issue_resp.status_code == 200
    assert issue_resp.data["status"] == "issued"
    assert issue_resp.data["invoice_number"].startswith("SIK-")

    # 6. Trop-perçu -> 400 INVOICE_OVERPAYMENT.
    overpay_resp = admin_client.post(
        f"/api/v1/internal/billing/invoices/{invoice_id}/payments",
        {
            "amount": "1180.01",
            "currency": "XOF",
            "method": PaymentMethod.BANK_TRANSFER,
            "reference": "VIR-OVER-API",
        },
        format="json",
    )
    assert overpay_resp.status_code == 400
    assert overpay_resp.data["code"] == "INVOICE_OVERPAYMENT"

    # 7. Paiement partiel puis solde -> paid.
    pay1 = admin_client.post(
        f"/api/v1/internal/billing/invoices/{invoice_id}/payments",
        {
            "amount": "500.00",
            "currency": "XOF",
            "method": PaymentMethod.BANK_TRANSFER,
            "reference": "VIR-API-1",
        },
        format="json",
    )
    assert pay1.status_code == 201
    assert pay1.data["invoice"]["status"] == "partially_paid"

    pay2 = admin_client.post(
        f"/api/v1/internal/billing/invoices/{invoice_id}/payments",
        {
            "amount": "680.00",
            "currency": "XOF",
            "method": PaymentMethod.MOBILE_MONEY_MANUAL,
            "reference": "MM-API-2",
        },
        format="json",
    )
    assert pay2.status_code == 201
    assert pay2.data["invoice"]["status"] == "paid"

    # 8. Annulation sur facture non soldée possible sur un nouveau brouillon.
    start2 = datetime(2026, 10, 1, tzinfo=UTC)
    end2 = datetime(2026, 11, 1, tzinfo=UTC)
    draft2 = admin_client.post(
        "/api/v1/internal/billing/invoices/draft",
        {
            "company_id": str(company.id),
            "period_start": start2.isoformat(),
            "period_end": end2.isoformat(),
        },
        format="json",
    )
    void_resp = admin_client.post(
        f"/api/v1/internal/billing/invoices/{draft2.data['id']}/void",
        {"reason": "Test annulation"},
        format="json",
    )
    assert void_resp.status_code == 200
    assert void_resp.data["status"] == "voided"

    # 9. RBAC interne : support, compliance reviewer et Owner tenant refusés en 403.
    denied_clients: list[APIClient] = []
    for role_code in ("internal_support", "internal_compliance_reviewer"):
        staff_user = _create_user(role_code, is_internal_staff=True)
        staff_secret = _enable_mfa(staff_user)
        _attach_internal_role(staff_user, role_code)
        denied_clients.append(_login_client(staff_user, totp_secret=staff_secret))

    tenant_owner = _create_user("tenant-owner")
    owner_secret = _enable_mfa(tenant_owner)
    _attach_member(company, tenant_owner, roles["owner"])
    denied_clients.append(_login_client(tenant_owner, totp_secret=owner_secret))

    for denied in denied_clients:
        assert denied.get("/api/v1/internal/billing/plans").status_code == 403
        assert denied.get("/api/v1/internal/billing/invoices").status_code == 403
        assert (
            denied.post(
                "/api/v1/internal/billing/plans",
                {"code": "forbidden", "name": "Forbidden"},
                format="json",
            ).status_code
            == 403
        )


def test_internal_billing_enforces_mfa_and_csrf() -> None:
    """Staff interne sans MFA -> 403 ; mutation interne sans jeton CSRF -> 403."""
    staff_no_mfa = _create_user("super-nomfa", is_internal_staff=True)
    _attach_internal_role(staff_no_mfa, "internal_super_admin")
    no_mfa_client = _login_client(staff_no_mfa)
    assert no_mfa_client.get("/api/v1/internal/billing/plans").status_code == 403

    super_admin = _create_user("super-csrf", is_internal_staff=True)
    secret = _enable_mfa(super_admin)
    _attach_internal_role(super_admin, "internal_super_admin")
    csrf_client = _login_client(super_admin, totp_secret=secret, enforce_csrf=True)
    # Appel POST sans HTTP_X_CSRFTOKEN -> refusé 403 par SessionAuthentication.
    resp = csrf_client.post(
        "/api/v1/internal/billing/plans",
        {"code": "no-csrf", "name": "No CSRF"},
        format="json",
    )
    assert resp.status_code == 403
