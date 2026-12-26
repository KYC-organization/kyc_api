"""Tests API Phase 10 (Lot 3) : endpoints internes, support, RBAC, MFA, CSRF et non-PII."""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from unittest.mock import patch

import pyotp
import pytest
from django.core.cache import cache
from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services.lifecycle import create_api_key
from apps.api_keys.services.seed import seed_api_key_scopes
from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog, AuditOutcome
from apps.billing.models import (
    CompanyPricingAssignment,
    Invoice,
    InvoiceStatus,
    PricingPlan,
)
from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
    CompanyStatus,
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
)
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.internal_admin.models import InternalSupportNote, InternalSupportNoteCategory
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
    VerificationDocument,
    VerificationDocumentSide,
    VerificationMode,
    VerificationStatus,
)
from apps.webhooks.models import (
    WebhookDelivery,
    WebhookDeliveryStatus,
    WebhookEndpoint,
    WebhookEventType,
)

pytestmark = pytest.mark.django_db
_PASSWORD = "StrongInternalAdmin!2026"
_TEST_PEPPERS = {1: "phase10-api-test-pepper-non-prod"}


@pytest.fixture(autouse=True)
def _clear_throttle_cache() -> Iterator[None]:
    """Isole les compteurs de limitation de débit entre tests."""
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
    """Active TOTP MFA sur un utilisateur et retourne son secret."""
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
) -> tuple[APIClient, str]:
    """Ouvre une session authentifiée et retourne (client, csrf_token)."""
    client = APIClient(enforce_csrf_checks=enforce_csrf)
    csrf_resp = client.get("/api/v1/auth/csrf")
    csrf_token = csrf_resp.cookies["csrftoken"].value
    headers = {"HTTP_X_CSRFTOKEN": csrf_token} if enforce_csrf else {}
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
    csrf_after = client.cookies.get("csrftoken")
    return client, (csrf_after.value if csrf_after is not None else csrf_token)


def _attach_internal_role(
    user: User,
    role_code: str,
    *,
    status: str = InternalRoleAssignmentStatus.ACTIVE,
) -> InternalRoleAssignment:
    """Attribue un rôle interne au membre staff."""
    role = Role.objects.get(company__isnull=True, scope=RBACScope.INTERNAL, code=role_code)
    now_utc = timezone.now()
    extra_fields: dict[str, Any] = {}
    if status == InternalRoleAssignmentStatus.SUSPENDED:
        extra_fields["suspended_at"] = now_utc
    elif status == InternalRoleAssignmentStatus.REVOKED:
        extra_fields["revoked_at"] = now_utc
    return InternalRoleAssignment.objects.create(
        user=user,
        role=role,
        status=status,
        **extra_fields,
    )


def _login_internal_staff(
    role_code: str,
    *,
    with_mfa: bool = True,
    assignment_status: str = InternalRoleAssignmentStatus.ACTIVE,
    enforce_csrf: bool = False,
) -> tuple[User, APIClient, str]:
    """Crée un membre staff interne et ouvre sa session."""
    user = _create_user(role_code, is_internal_staff=True)
    secret = _enable_mfa(user) if with_mfa else None
    _attach_internal_role(user, role_code, status=assignment_status)
    client, csrf_token = _login_client(user, totp_secret=secret, enforce_csrf=enforce_csrf)
    return user, client, csrf_token


def _assert_security_headers(response: Any) -> None:
    """Vérifie no-store, no-cache et nosniff sur toutes les réponses internes."""
    assert response["Cache-Control"] == "no-store"
    assert response["Pragma"] == "no-cache"
    assert response["X-Content-Type-Options"] == "nosniff"


def _noop_guard(_company: Company, _actor: User) -> None:
    """Garde factice pour préparer une clé API B2B de test."""


def _create_support_dataset(prefix: str) -> dict[str, Any]:
    """Prépare un jeu complet multi-tenant sans données réelles ni vraies images."""
    seed_api_key_scopes()
    suffix = uuid.uuid4().hex[:8]
    now_utc = timezone.now()
    company = Company.objects.create(
        name=f"Support Co {prefix}-{suffix}",
        slug=f"support-co-{prefix}-{suffix}",
        country_code="TG",
        status=CompanyStatus.SANDBOX,
    )
    roles = create_tenant_system_roles(company)
    owner = _create_user(f"owner-{prefix}")
    Membership.objects.create(
        company=company,
        user=owner,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        created_key = create_api_key(
            company=company,
            actor=owner,
            name=f"Key {prefix}",
            environment=APIKeyEnvironment.SANDBOX,
            scope_codes=["verifications:read", "usage:read"],
            ttl_days=30,
            post_lock_guard=_noop_guard,
        )
    api_key = created_key.api_key
    raw_key = created_key.raw_key

    pending_app = CompanyApplication.objects.create(
        company=company,
        application_type=CompanyApplicationType.ONBOARDING,
        status=CompanyApplicationStatus.SUBMITTED,
        legal_name=f"Support Legal {suffix}",
        registration_number=f"RCCM-{suffix}",
        tax_id=f"NIF-{suffix}",
        registered_address="10 Rue Demo",
        business_sector="Fintech",
        contact_email="contact@example.invalid",
        contact_phone="+22890000001",
        submitted_at=now_utc - timedelta(hours=2),
    )

    plan = PricingPlan.objects.create(
        code=f"std-{suffix}",
        name="Standard XOF",
        currency="XOF",
        tax_rate_percent=Decimal("18.00"),
    )
    CompanyPricingAssignment.objects.create(
        company=company,
        plan=plan,
        effective_from=now_utc - timedelta(days=5),
    )
    Invoice.objects.create(
        company=company,
        invoice_number=f"SIK-2026-{suffix[:6]}",
        status=InvoiceStatus.ISSUED,
        currency="XOF",
        period_start=datetime(2026, 1, 1, tzinfo=UTC),
        period_end=datetime(2026, 2, 1, tzinfo=UTC),
        issued_at=now_utc - timedelta(days=5),
        due_at=now_utc - timedelta(days=1),
        subtotal_amount=Decimal("2500.00"),
        tax_amount=Decimal("450.00"),
        total_amount=Decimal("2950.00"),
        amount_paid=Decimal("0.00"),
        billable_units=5,
    )

    verification = Verification.objects.create(
        company=company,
        environment=APIKeyEnvironment.SANDBOX,
        api_key_id=api_key.id,
        mode=VerificationMode.VERIFICATION,
        document_type="national_id",
        country="TG",
        external_reference=f"ref-{suffix}",
        status=VerificationStatus.PROCESSING,
        processing_started_at=now_utc,
        field_verdicts={"last_name": "match"},
        declared_data_encrypted="secret-encrypted-pii-blob",
        declared_data_key_version=1,
        processing_attempts=1,
        expires_at=now_utc + timedelta(days=30),
    )
    VerificationDocument.objects.create(
        verification=verification,
        document_side=VerificationDocumentSide.FRONT,
        storage_key=f"private/cni/{suffix}/front.jpg",
        content_type="image/jpeg",
        size_bytes=1234,
        sha256="a" * 64,
    )

    usage = UsageRecord.objects.create(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        verification_id=verification.id,
        api_key_id=api_key.id,
        idempotency_key=f"idem-usage-{suffix}",
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        document_type="national_id",
        country="TG",
        verification_status=UsageVerificationStatus.COMPLETED,
        comparison_result="match",
        is_simulated=False,
        units=2,
        billing_status=UsageBillingStatus.COUNTED,
        occurred_at=now_utc - timedelta(hours=1),
    )

    endpoint = WebhookEndpoint.objects.create(
        company=company,
        environment=APIKeyEnvironment.SANDBOX,
        url="https://hooks.example.invalid/sikaid?token=topsecret#fragment",
        subscribed_events=[WebhookEventType.VERIFICATION_COMPLETED],
        secret_encrypted="encrypted-webhook-secret-blob",
        secret_key_version=1,
        secret_prefix="whsec_test12",
        is_active=True,
    )
    failed_delivery = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        verification_id=verification.id,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED, "secret": "leak"},
        status=WebhookDeliveryStatus.FAILED,
        attempt_count=3,
        max_attempts=3,
        last_http_status=502,
        last_error_code="HTTP_502",
        failed_at=now_utc - timedelta(minutes=10),
    )

    audit_log = AuditLog.objects.create(
        company_id=company.id,
        actor_type=AuditActorType.USER,
        actor_user_id=owner.id,
        action=AuditAction.API_KEY_CREATED,
        target_type="api_key",
        target_id=api_key.id,
        outcome=AuditOutcome.SUCCESS,
        ip_address="198.51.100.25",
        user_agent="SikaTestBrowser/1.0",
        metadata={"token": "raw-secret-must-redact", "scope": "verifications:read"},
    )

    return {
        "company": company,
        "roles": roles,
        "owner": owner,
        "api_key": api_key,
        "raw_key": raw_key,
        "application": pending_app,
        "plan": plan,
        "verification": verification,
        "usage": usage,
        "endpoint": endpoint,
        "delivery": failed_delivery,
        "audit_log": audit_log,
    }


def _assert_all_support_routes_status(
    client: APIClient,
    ctx: dict[str, Any],
    *,
    expected_get: int,
    expected_post_note: int,
    expected_post_replay: int,
) -> None:
    """Vérifie la matrice de codes HTTP sur toutes les routes /api/v1/internal/support/..."""
    company_id = ctx["company"].id
    verification_id = ctx["verification"].id
    delivery_id = ctx["delivery"].id

    get_urls = [
        f"/api/v1/internal/support/companies/{company_id}/overview",
        f"/api/v1/internal/support/companies/{company_id}/notes",
        "/api/v1/internal/support/verifications",
        f"/api/v1/internal/support/verifications/{verification_id}",
        "/api/v1/internal/support/webhook-deliveries",
        f"/api/v1/internal/support/webhook-deliveries/{delivery_id}",
        "/api/v1/internal/support/usage",
    ]
    for url in get_urls:
        resp = client.get(url)
        assert resp.status_code == expected_get, f"GET {url} -> {resp.status_code}"
        _assert_security_headers(resp)

    note_resp = client.post(
        f"/api/v1/internal/support/companies/{company_id}/notes",
        {"category": InternalSupportNoteCategory.GENERAL, "body": "Vérification support"},
        format="json",
    )
    assert note_resp.status_code == expected_post_note
    _assert_security_headers(note_resp)

    replay_resp = client.post(
        f"/api/v1/internal/support/webhook-deliveries/{delivery_id}/replay",
        {"reason": "Endpoint partenaire rétabli"},
        format="json",
    )
    assert replay_resp.status_code == expected_post_replay
    _assert_security_headers(replay_resp)


def test_rbac_matrix_all_12_routes_and_phase2_phase9_non_regression(
    django_capture_on_commit_callbacks: Any,
) -> None:
    """Valide la matrice complète des 3 rôles internes + non-régression Phase 2 et Phase 9."""
    ctx = _create_support_dataset("rbac")
    app_id = ctx["application"].id
    core_urls = [
        "/api/v1/internal/overview",
        "/api/v1/internal/applications",
        f"/api/v1/internal/applications/{app_id}",
        "/api/v1/internal/audit-logs",
    ]

    # 1. internal_compliance_reviewer : core = 200, support = 403 strict, billing = 403.
    _, reviewer_client, _ = _login_internal_staff("internal_compliance_reviewer")
    for url in core_urls:
        resp = reviewer_client.get(url)
        assert resp.status_code == 200, f"Reviewer devrait avoir 200 sur {url}"
        _assert_security_headers(resp)
    _assert_all_support_routes_status(
        reviewer_client,
        ctx,
        expected_get=403,
        expected_post_note=403,
        expected_post_replay=403,
    )
    assert reviewer_client.get("/api/v1/internal/billing/plans").status_code == 403

    # 2. internal_support : core = 200, support = 200/201, billing = 403.
    _, support_client, _ = _login_internal_staff("internal_support")
    for url in core_urls:
        resp = support_client.get(url)
        assert resp.status_code == 200, f"Support devrait avoir 200 sur {url}"
        _assert_security_headers(resp)
    with patch("apps.internal_admin.services.support_webhooks.enqueue_webhook_delivery") as enq:
        with django_capture_on_commit_callbacks(execute=True):
            _assert_all_support_routes_status(
                support_client,
                ctx,
                expected_get=200,
                expected_post_note=201,
                expected_post_replay=200,
            )
        enq.assert_called_once_with(ctx["delivery"].id)
    assert support_client.get("/api/v1/internal/billing/plans").status_code == 403

    # 3. internal_super_admin : toutes les 12 routes + Phase 2 + Phase 9 restent fonctionnelles.
    ctx["delivery"].refresh_from_db()
    ctx["delivery"].status = WebhookDeliveryStatus.FAILED
    ctx["delivery"].failed_at = timezone.now()
    ctx["delivery"].next_retry_at = None
    ctx["delivery"].save(update_fields=["status", "failed_at", "next_retry_at"])

    _, super_client, _ = _login_internal_staff("internal_super_admin")
    for url in core_urls:
        resp = super_client.get(url)
        assert resp.status_code == 200
        _assert_security_headers(resp)
    with patch("apps.internal_admin.services.support_webhooks.enqueue_webhook_delivery") as enq2:
        with django_capture_on_commit_callbacks(execute=True):
            _assert_all_support_routes_status(
                super_client,
                ctx,
                expected_get=200,
                expected_post_note=201,
                expected_post_replay=200,
            )
        enq2.assert_called_once_with(ctx["delivery"].id)

    # Non-régression Phase 2 & Phase 9.
    assert super_client.get("/api/v1/internal/companies").status_code == 200
    assert super_client.get("/api/v1/internal/billing/plans").status_code == 200
    # Un dossier en attente garde la route Phase 2 d'approbation onboarding fonctionnelle.
    ctx["company"].status = CompanyStatus.PENDING_VALIDATION
    ctx["company"].save(update_fields=["status"])
    approve_resp = super_client.post(
        f"/api/v1/internal/applications/{app_id}/approve-onboarding",
        {},
        format="json",
    )
    assert approve_resp.status_code == 200


def test_internal_admin_rejects_anon_b2b_key_tenant_nomfa_and_inactive_staff() -> None:
    """Anonyme, clé API B2B, Owner tenant, staff sans MFA, suspendu et révoqué -> refusés."""
    ctx = _create_support_dataset("sec")
    company = ctx["company"]
    target_urls = [
        "/api/v1/internal/overview",
        "/api/v1/internal/applications",
        "/api/v1/internal/audit-logs",
        f"/api/v1/internal/support/companies/{company.id}/overview",
        "/api/v1/internal/support/verifications",
        "/api/v1/internal/support/webhook-deliveries",
        "/api/v1/internal/support/usage",
    ]

    # Anonyme -> 403.
    anon = APIClient()
    for url in target_urls:
        resp = anon.get(url)
        assert resp.status_code == 403
        _assert_security_headers(resp)

    # Clé API B2B active sans cookie session -> 401/403 (403 SessionAuthentication).
    b2b = APIClient()
    for url in target_urls:
        resp = b2b.get(url, HTTP_AUTHORIZATION=f"Api-Key {ctx['raw_key']}")
        assert resp.status_code in (401, 403)
        _assert_security_headers(resp)

    # Owner tenant avec MFA vérifiée -> 403.
    owner_secret = _enable_mfa(ctx["owner"])
    owner_client, _ = _login_client(ctx["owner"], totp_secret=owner_secret)
    for url in target_urls:
        resp = owner_client.get(url)
        assert resp.status_code == 403
        _assert_security_headers(resp)

    # Staff interne sans MFA -> 403.
    _, no_mfa_client, _ = _login_internal_staff("internal_support", with_mfa=False)
    for url in target_urls:
        assert no_mfa_client.get(url).status_code == 403

    # Staff interne suspendu puis révoqué -> 403.
    for bad_status in (
        InternalRoleAssignmentStatus.SUSPENDED,
        InternalRoleAssignmentStatus.REVOKED,
    ):
        _, bad_client, _ = _login_internal_staff(
            "internal_super_admin",
            assignment_status=bad_status,
        )
        for url in target_urls:
            assert bad_client.get(url).status_code == 403


def test_internal_admin_csrf_and_method_not_allowed() -> None:
    """POST sans CSRF -> 403, avec CSRF -> 201/200 ; méthodes non supportées -> 405."""
    ctx = _create_support_dataset("csrf")
    company_id = ctx["company"].id
    delivery_id = ctx["delivery"].id
    _, client, csrf_token = _login_internal_staff("internal_support", enforce_csrf=True)

    # Sans jeton CSRF -> 403.
    no_csrf_note = client.post(
        f"/api/v1/internal/support/companies/{company_id}/notes",
        {"body": "Sans CSRF"},
        format="json",
    )
    assert no_csrf_note.status_code == 403
    _assert_security_headers(no_csrf_note)

    no_csrf_replay = client.post(
        f"/api/v1/internal/support/webhook-deliveries/{delivery_id}/replay",
        {"reason": "Sans CSRF"},
        format="json",
    )
    assert no_csrf_replay.status_code == 403

    # Avec jeton CSRF -> 201 et 200.
    ok_note = client.post(
        f"/api/v1/internal/support/companies/{company_id}/notes",
        {"body": "Avec CSRF valide"},
        format="json",
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert ok_note.status_code == 201
    _assert_security_headers(ok_note)

    with patch("apps.internal_admin.services.support_webhooks.enqueue_webhook_delivery"):
        ok_replay = client.post(
            f"/api/v1/internal/support/webhook-deliveries/{delivery_id}/replay",
            {"reason": "Rejeu avec CSRF valide"},
            format="json",
            HTTP_X_CSRFTOKEN=csrf_token,
        )
    assert ok_replay.status_code == 200

    # Mutations interdites -> 405 Method Not Allowed.
    headers = {"HTTP_X_CSRFTOKEN": csrf_token}
    for url in (
        "/api/v1/internal/overview",
        "/api/v1/internal/applications",
        "/api/v1/internal/audit-logs",
        f"/api/v1/internal/support/companies/{company_id}/overview",
        "/api/v1/internal/support/verifications",
        "/api/v1/internal/support/usage",
    ):
        resp = client.post(url, {}, format="json", **headers)
        assert resp.status_code == 405
        _assert_security_headers(resp)

    assert (
        client.patch(
            f"/api/v1/internal/support/companies/{company_id}/notes",
            {},
            format="json",
            **headers,
        ).status_code
        == 405
    )
    assert (
        client.delete(
            f"/api/v1/internal/support/companies/{company_id}/notes",
            **headers,
        ).status_code
        == 405
    )
    assert (
        client.get(
            f"/api/v1/internal/support/webhook-deliveries/{delivery_id}/replay"
        ).status_code
        == 405
    )


def test_internal_admin_validation_not_found_and_replay_conflicts() -> None:
    """Vérifie 400 (filtres), 404 (UUID inconnu) et 409 (états non rejouables)."""
    ctx = _create_support_dataset("errors")
    _, client, _ = _login_internal_staff("internal_support")

    # 400 : période > 366j en day, from >= to, enum/UUID/bool invalides.
    too_long = client.get(
        "/api/v1/internal/overview?from=2025-01-01T00:00:00Z"
        "&to=2026-06-01T00:00:00Z&granularity=day"
    )
    assert too_long.status_code == 400
    _assert_security_headers(too_long)

    bad_bounds = client.get(
        "/api/v1/internal/audit-logs?from=2026-05-02T00:00:00Z&to=2026-05-01T00:00:00Z"
    )
    assert bad_bounds.status_code == 400

    assert client.get("/api/v1/internal/applications?status=unknown").status_code == 400
    assert client.get("/api/v1/internal/support/usage?is_simulated=maybe").status_code == 400
    assert client.get("/api/v1/internal/support/verifications?company_id=bad").status_code == 400

    # 404 : UUID inconnu sur les 4 routes de détail / entreprise.
    missing_id = uuid.uuid4()
    for url in (
        f"/api/v1/internal/applications/{missing_id}",
        f"/api/v1/internal/support/companies/{missing_id}/overview",
        f"/api/v1/internal/support/verifications/{missing_id}",
        f"/api/v1/internal/support/webhook-deliveries/{missing_id}",
    ):
        resp = client.get(url)
        assert resp.status_code == 404
        _assert_security_headers(resp)
    assert (
        client.post(
            f"/api/v1/internal/support/webhook-deliveries/{missing_id}/replay",
            {"reason": "Test 404"},
            format="json",
        ).status_code
        == 404
    )

    # 409 : livraison déjà succeeded -> conflit.
    delivery = ctx["delivery"]
    delivery.status = WebhookDeliveryStatus.SUCCEEDED
    delivery.failed_at = None
    delivery.delivered_at = timezone.now()
    delivery.save(update_fields=["status", "failed_at", "delivered_at"])
    conflict_status = client.post(
        f"/api/v1/internal/support/webhook-deliveries/{delivery.id}/replay",
        {"reason": "Déjà livrée"},
        format="json",
    )
    assert conflict_status.status_code == 409
    assert conflict_status.data["code"] == "WEBHOOK_DELIVERY_NOT_FAILED"

    # 409 : endpoint inactif -> conflit.
    delivery.status = WebhookDeliveryStatus.FAILED
    delivery.delivered_at = None
    delivery.failed_at = timezone.now()
    delivery.save(update_fields=["status", "delivered_at", "failed_at"])
    ctx["endpoint"].is_active = False
    ctx["endpoint"].save(update_fields=["is_active"])
    conflict_endpoint = client.post(
        f"/api/v1/internal/support/webhook-deliveries/{delivery.id}/replay",
        {"reason": "Endpoint désactivé"},
        format="json",
    )
    assert conflict_endpoint.status_code == 409
    assert conflict_endpoint.data["code"] == "WEBHOOK_ENDPOINT_INACTIVE"

    # 409 : entreprise closed -> conflit.
    ctx["endpoint"].is_active = True
    ctx["endpoint"].save(update_fields=["is_active"])
    ctx["company"].status = CompanyStatus.CLOSED
    ctx["company"].save(update_fields=["status"])
    conflict_closed = client.post(
        f"/api/v1/internal/support/webhook-deliveries/{delivery.id}/replay",
        {"reason": "Entreprise fermée"},
        format="json",
    )
    assert conflict_closed.status_code == 409
    assert conflict_closed.data["code"] == "COMPANY_CLOSED"


def test_internal_admin_projections_redaction_and_decimal_contracts() -> None:
    """Vérifie zéro PII, zéro secret, Decimal en chaîne, et séparation note vs AuditLog."""
    ctx = _create_support_dataset("redact")
    company = ctx["company"]
    _, support_client, _ = _login_internal_staff("internal_support")

    # 1. Overview global : montants facturation en chaînes Decimal.
    ov_resp = support_client.get("/api/v1/internal/overview")
    assert ov_resp.status_code == 200
    xof_summary = ov_resp.data["billing"]["by_currency"]["XOF"]
    assert isinstance(xof_summary["invoiced_amount"], str)
    assert isinstance(xof_summary["collected_amount"], str)
    assert isinstance(xof_summary["outstanding_amount"], str)
    assert "." in xof_summary["invoiced_amount"]

    # 2. Audit logs globaux : omission ip_address/user_agent et rédaction metadata.
    audit_resp = support_client.get(f"/api/v1/internal/audit-logs?company_id={company.id}")
    assert audit_resp.status_code == 200
    target_audit_id = str(ctx["audit_log"].id)
    entry = next(item for item in audit_resp.data["results"] if item["id"] == target_audit_id)
    assert "ip_address" not in entry
    assert "user_agent" not in entry
    assert entry["metadata"]["token"] == "[REDACTED]"
    assert entry["metadata"]["scope"] == "verifications:read"

    # 3. Fiche support entreprise : plan_code et compteurs factures sans montants.
    comp_resp = support_client.get(f"/api/v1/internal/support/companies/{company.id}/overview")
    assert comp_resp.status_code == 200
    billing_summary = comp_resp.data["billing_summary"]
    assert billing_summary["active_plan_code"] == ctx["plan"].code
    assert billing_summary["overdue_invoices_count"] == 1
    for forbidden in ("subtotal_amount", "tax_amount", "total_amount", "paid_amount", "payments"):
        assert forbidden not in billing_summary

    # 4. Vérifications support : zéro CNI, zéro storage_key/sha256, zéro PII.
    verif_url = f"/api/v1/internal/support/verifications/{ctx['verification'].id}"
    verif_resp = support_client.get(verif_url)
    assert verif_resp.status_code == 200
    assert verif_resp.data["document_count"] == 1
    forbidden_verif_fields = (
        "declared_data_encrypted",
        "declared_data",
        "documents",
        "storage_key",
        "sha256",
    )
    for forbidden in forbidden_verif_fields:
        assert forbidden not in verif_resp.data

    # 5. Webhook deliveries support : URL sans query/fragment, zéro secret, zéro payload.
    delivery_url = f"/api/v1/internal/support/webhook-deliveries/{ctx['delivery'].id}"
    deliv_resp = support_client.get(delivery_url)
    assert deliv_resp.status_code == 200
    assert deliv_resp.data["endpoint_url"] == "https://hooks.example.invalid/sikaid"
    assert "topsecret" not in str(deliv_resp.data)
    for forbidden in ("payload", "signing_secret", "signing_secret_encrypted"):
        assert forbidden not in deliv_resp.data

    # 6. Note support append-only : stockée dans InternalSupportNote, pas dans AuditLog.
    note_text = "Relance effectuée — ne pas exposer dans audit"
    note_resp = support_client.post(
        f"/api/v1/internal/support/companies/{company.id}/notes",
        {"category": InternalSupportNoteCategory.WEBHOOK, "body": note_text},
        format="json",
    )
    assert note_resp.status_code == 201
    note = InternalSupportNote.objects.get(pk=note_resp.data["id"])
    assert note.body == note_text
    audit_note = AuditLog.objects.get(
        action=AuditAction.INTERNAL_SUPPORT_NOTE_CREATED,
        target_id=note.id,
    )
    assert note_text not in str(audit_note.metadata)
