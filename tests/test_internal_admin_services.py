"""Tests Lot 2 Phase 10 : services overview, dossiers, audit global et support."""

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from unittest.mock import patch

import pytest
from django.utils import timezone

from apps.api_keys.models import APIKey, APIKeyEnvironment, APIKeyStatus
from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog, AuditOutcome
from apps.billing.models import (
    CompanyPricingAssignment,
    Invoice,
    InvoiceStatus,
    PaymentMethod,
    PaymentRecord,
    PricingPlan,
)
from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
    CompanyStatus,
    Membership,
    Role,
)
from apps.internal_admin.exceptions import (
    InternalAdminConflictError,
    InternalAdminNotFoundError,
    InternalAdminValidationError,
)
from apps.internal_admin.models import InternalSupportNoteCategory
from apps.internal_admin.services.applications import (
    get_internal_application_detail,
    list_internal_applications,
    parse_application_filters,
)
from apps.internal_admin.services.audit import (
    list_internal_audit_logs,
    parse_audit_filters,
    serialize_internal_audit_entry,
)
from apps.internal_admin.services.overview import (
    get_internal_overview,
    parse_overview_filters,
)
from apps.internal_admin.services.support import (
    create_support_note,
    get_support_company_overview,
    get_support_verification_detail,
    get_support_webhook_delivery_detail,
    list_support_notes,
    list_support_usage_records,
    list_support_verifications,
    list_support_webhook_deliveries,
    parse_support_usage_filters,
    parse_support_verification_filters,
    parse_support_webhook_filters,
    replay_failed_webhook_delivery,
    serialize_support_usage_record,
    serialize_support_verification,
    serialize_support_webhook_delivery,
)
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageVerificationStatus,
)
from apps.users.models import User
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


def _create_user(prefix: str = "staff") -> User:
    """Crée un utilisateur de test unique."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@example.com",
        password="ValidTestPassword123!",
    )


def _create_company(
    prefix: str,
    *,
    status: str = CompanyStatus.ACTIVE,
) -> Company:
    """Crée une entreprise B2B avec un slug unique."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"IntAdmin {prefix} {suffix}",
        slug=f"intadm-{prefix}-{suffix}",
        status=status,
    )


def _create_usage(
    company: Company,
    *,
    environment: str,
    occurred_at: datetime,
    billing_status: str = UsageBillingStatus.COUNTED,
    units: int = 1,
    is_simulated: bool = False,
) -> UsageRecord:
    """Crée un UsageRecord valide pour les tests d'agrégation et support."""
    return UsageRecord.objects.create(
        company=company,
        environment=environment,
        verification_id=uuid.uuid4(),
        api_key_id=uuid.uuid4(),
        idempotency_key=f"idem-{uuid.uuid4().hex}",
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        verification_status=UsageVerificationStatus.COMPLETED,
        billing_status=billing_status,
        units=units,
        is_simulated=is_simulated,
        occurred_at=occurred_at,
    )


def _create_endpoint(
    company: Company,
    *,
    url: str = "https://client.example.com/webhooks/sikaid?token=secret-url-token#frag",
    is_active: bool = True,
    deleted_at: datetime | None = None,
) -> WebhookEndpoint:
    """Crée un WebhookEndpoint avec secret chiffré simulé."""
    return WebhookEndpoint.objects.create(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        url=url,
        subscribed_events=[WebhookEventType.VERIFICATION_COMPLETED],
        secret_encrypted="fernet-encrypted-secret-blob",
        secret_key_version=1,
        secret_prefix="whsec_test12",
        is_active=is_active,
        deleted_at=deleted_at,
    )


def _create_delivery(
    company: Company,
    endpoint: WebhookEndpoint,
    *,
    status: str = WebhookDeliveryStatus.FAILED,
    attempt_count: int = 5,
    max_attempts: int = 5,
) -> WebhookDelivery:
    """Crée un WebhookDelivery cohérent avec les contraintes PostgreSQL."""
    now = timezone.now()
    return WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=endpoint.environment,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        verification_id=uuid.uuid4(),
        payload={"event": "verification.completed"},
        status=status,
        attempt_count=attempt_count,
        max_attempts=max_attempts,
        failed_at=now if status == WebhookDeliveryStatus.FAILED else None,
        delivered_at=now if status == WebhookDeliveryStatus.SUCCEEDED else None,
        next_retry_at=now if status == WebhookDeliveryStatus.PENDING else None,
        last_error_code="HTTP_502" if status == WebhookDeliveryStatus.FAILED else "",
        last_http_status=502 if status == WebhookDeliveryStatus.FAILED else 200,
    )


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------


def test_overview_period_validation_and_utc_aggregations_decimal() -> None:
    """Vérifie [from, to) UTC, plafond 366j sur day, Decimal strict et zéro PII."""
    with pytest.raises(InternalAdminValidationError):
        parse_overview_filters({"from": "2026-12-01", "to": "2026-12-01"})
    with pytest.raises(InternalAdminValidationError):
        parse_overview_filters(
            {"from": "2025-01-01", "to": "2026-06-01", "granularity": "day"}
        )

    # La granularité month autorise une plage supérieure à 366 jours.
    monthly = parse_overview_filters(
        {"from": "2025-01-01", "to": "2026-06-01", "granularity": "month"}
    )
    assert monthly.granularity == "month"

    company = _create_company("ov-act", status=CompanyStatus.ACTIVE)
    _create_company("ov-pend", status=CompanyStatus.PENDING_VALIDATION)
    CompanyApplication.objects.create(
        company=company,
        application_type=CompanyApplicationType.ONBOARDING,
        status=CompanyApplicationStatus.SUBMITTED,
        submitted_at=datetime(2026, 12, 10, tzinfo=UTC),
    )

    t_in = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
    t_edge_out = datetime(2026, 12, 20, 0, 0, tzinfo=UTC)
    _create_usage(company, environment=APIKeyEnvironment.LIVE, occurred_at=t_in, units=3)
    _create_usage(company, environment=APIKeyEnvironment.SANDBOX, occurred_at=t_in, units=2)
    # Borne droite 'to' strictement exclue par [from, to).
    _create_usage(company, environment=APIKeyEnvironment.LIVE, occurred_at=t_edge_out, units=9)

    Verification.objects.create(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        api_key_id=uuid.uuid4(),
        mode=VerificationMode.EXTRACTION,
        status=VerificationStatus.COMPLETED,
        completed_at=t_in,
        created_at=t_in,
        expires_at=t_in + timedelta(days=30),
    )
    endpoint = _create_endpoint(company)
    delivery = _create_delivery(company, endpoint, status=WebhookDeliveryStatus.FAILED)
    WebhookDelivery.objects.filter(pk=delivery.pk).update(created_at=t_in)

    invoice = Invoice.objects.create(
        company=company,
        status=InvoiceStatus.PARTIALLY_PAID,
        invoice_number=f"SIK-2026-{uuid.uuid4().hex[:6]}",
        period_start=datetime(2026, 11, 1, tzinfo=UTC),
        period_end=datetime(2026, 12, 1, tzinfo=UTC),
        currency="XOF",
        subtotal_amount=Decimal("1500.00"),
        tax_amount=Decimal("0.00"),
        total_amount=Decimal("1500.00"),
        amount_paid=Decimal("500.00"),
        billable_units=3,
        issued_at=t_in,
        due_at=timezone.now() - timedelta(days=2),
    )
    PaymentRecord.objects.create(
        invoice=invoice,
        company=company,
        amount=Decimal("500.00"),
        currency="XOF",
        method=PaymentMethod.BANK_TRANSFER,
        reference=f"PAY-{uuid.uuid4().hex[:8]}",
        paid_at=t_in,
    )

    filters = parse_overview_filters({"from": "2026-12-01", "to": "2026-12-20"})
    overview = get_internal_overview(filters)

    assert overview["companies"]["by_status"][CompanyStatus.ACTIVE] >= 1
    assert overview["companies"]["by_status"][CompanyStatus.PENDING_VALIDATION] >= 1
    assert overview["applications"]["pending_review"] >= 1
    assert overview["usage"]["total_units"] == 5
    assert overview["usage"]["by_environment"]["live"]["units"] == 3
    assert overview["usage"]["by_environment"]["sandbox"]["units"] == 2
    assert overview["verifications"]["total"] == 1
    assert overview["webhooks"]["by_status"][WebhookDeliveryStatus.FAILED] == 1
    assert overview["webhooks"]["active_endpoints"] >= 1

    xof = overview["billing"]["by_currency"]["XOF"]
    assert isinstance(xof["invoiced_amount"], Decimal)
    assert isinstance(xof["collected_amount"], Decimal)
    assert isinstance(xof["outstanding_amount"], Decimal)
    assert xof["invoiced_amount"] == Decimal("1500.00")
    assert xof["collected_amount"] == Decimal("500.00")
    assert xof["outstanding_amount"] == Decimal("1000.00")
    assert xof["overdue_count"] >= 1


# ---------------------------------------------------------------------------
# Applications & Global Audit
# ---------------------------------------------------------------------------


def test_internal_applications_filtering_and_404() -> None:
    """Vérifie le filtrage des dossiers et le 404 sur identifiant inconnu."""
    company_a = _create_company("app-a")
    company_b = _create_company("app-b")
    app_a = CompanyApplication.objects.create(
        company=company_a,
        application_type=CompanyApplicationType.ONBOARDING,
        status=CompanyApplicationStatus.SUBMITTED,
        submitted_at=timezone.now(),
    )
    CompanyApplication.objects.create(
        company=company_b,
        application_type=CompanyApplicationType.PRODUCTION_UPGRADE,
        status=CompanyApplicationStatus.APPROVED,
    )

    filters = parse_application_filters(
        {
            "status": CompanyApplicationStatus.SUBMITTED,
            "application_type": CompanyApplicationType.ONBOARDING,
            "company_id": str(company_a.id),
        }
    )
    results = list(list_internal_applications(filters))
    assert [item.id for item in results] == [app_a.id]
    assert get_internal_application_detail(app_a.id).id == app_a.id

    with pytest.raises(InternalAdminNotFoundError):
        get_internal_application_detail(uuid.uuid4())


def test_internal_audit_filters_and_privacy_sanitization() -> None:
    """Vérifie les filtres AuditLog, l'omission IP/UA et le réassainissement metadata."""
    company = _create_company("audit")
    actor_id = uuid.uuid4()
    created_at = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
    entry = AuditLog.objects.create(
        company_id=company.id,
        actor_type=AuditActorType.USER,
        actor_user_id=actor_id,
        action=AuditAction.WEBHOOK_CREATED,
        target_type="webhook_endpoint",
        target_id=uuid.uuid4(),
        outcome=AuditOutcome.SUCCESS,
        metadata={"endpoint_id": "ep-1", "raw_secret": "leak", "token": "abc"},
        ip_address="198.51.100.42",
        user_agent="Mozilla/5.0 SecretBrowser",
        created_at=created_at,
    )

    filters = parse_audit_filters(
        {
            "company_id": str(company.id),
            "action": AuditAction.WEBHOOK_CREATED,
            "outcome": AuditOutcome.SUCCESS,
            "actor_type": AuditActorType.USER,
            "actor_user_id": str(actor_id),
            "from": "2026-12-18T00:00:00Z",
            "to": "2026-12-19T00:00:00Z",
        }
    )
    entries = list(list_internal_audit_logs(filters))
    assert [item.id for item in entries] == [entry.id]

    projected = serialize_internal_audit_entry(entry)
    assert "ip_address" not in projected
    assert "user_agent" not in projected
    assert projected["metadata"]["endpoint_id"] == "ep-1"
    assert projected["metadata"]["raw_secret"] == "[REDACTED]"
    assert projected["metadata"]["token"] == "[REDACTED]"


# ---------------------------------------------------------------------------
# Support : Overview, Notes, Verifications, Usage, Webhooks & Replay
# ---------------------------------------------------------------------------


def test_support_company_overview_least_privilege_and_notes_audit() -> None:
    """Vérifie la fiche support sans montants financiers et les notes append-only sans fuite."""
    company = _create_company("supp-co")
    user = _create_user("supp-member")
    staff = _create_user("supp-agent")
    role = Role.objects.create(company=company, scope="tenant", name="Owner", code="owner")
    Membership.objects.create(user=user, company=company, role=role)
    APIKey.objects.create(
        company=company,
        name="Live Key",
        environment=APIKeyEnvironment.LIVE,
        prefix=f"sk_live_{uuid.uuid4().hex[:8]}",
        key_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        default_ttl_days=90,
        expires_at=timezone.now() + timedelta(days=90),
        status=APIKeyStatus.ACTIVE,
    )
    plan = PricingPlan.objects.create(code=f"pro-{uuid.uuid4().hex[:6]}", name="Pro")
    CompanyPricingAssignment.objects.create(
        company=company,
        plan=plan,
        effective_from=timezone.now() - timedelta(days=5),
    )
    Invoice.objects.create(
        company=company,
        status=InvoiceStatus.ISSUED,
        invoice_number=f"SIK-2026-{uuid.uuid4().hex[:6]}",
        period_start=datetime(2026, 11, 1, tzinfo=UTC),
        period_end=datetime(2026, 12, 1, tzinfo=UTC),
        total_amount=Decimal("2500.00"),
        due_at=timezone.now() - timedelta(days=1),
        issued_at=timezone.now() - timedelta(days=10),
    )

    with pytest.raises(InternalAdminValidationError):
        create_support_note(
            company_id=company.id,
            actor_user=staff,
            author_role_code="internal_support",
            category=InternalSupportNoteCategory.GENERAL,
            body="   ",
        )
    with pytest.raises(InternalAdminValidationError):
        create_support_note(
            company_id=company.id,
            actor_user=staff,
            author_role_code="internal_support",
            category=InternalSupportNoteCategory.GENERAL,
            body="Note valide",
            target_type="",
            target_id=uuid.uuid4(),
        )

    secret_body = "Appel client : erreur webhook temporaire côté partenaire."
    note = create_support_note(
        company_id=company.id,
        actor_user=staff,
        author_role_code="internal_support",
        category=InternalSupportNoteCategory.WEBHOOK,
        target_type="company",
        target_id=company.id,
        body=secret_body,
    )

    audit = AuditLog.objects.get(
        action=AuditAction.INTERNAL_SUPPORT_NOTE_CREATED,
        target_id=note.id,
    )
    assert audit.metadata == {
        "note_id": str(note.id),
        "category": InternalSupportNoteCategory.WEBHOOK,
        "target_type": "company",
        "target_id": str(company.id),
    }
    assert "body" not in audit.metadata
    assert secret_body not in str(audit.metadata)

    assert list_support_notes(company.id, category=InternalSupportNoteCategory.WEBHOOK).count() == 1

    overview = get_support_company_overview(company.id)
    assert overview["resources"]["active_memberships"] == 1
    assert overview["resources"]["api_keys"]["active_live"] == 1
    billing = overview["billing_summary"]
    assert billing["active_plan_code"] == plan.code
    assert billing["invoice_counts_by_status"][InvoiceStatus.ISSUED] == 1
    assert billing["overdue_invoices_count"] == 1
    # Aucun montant, aucune ligne financière et aucun préfixe de clé ne doit être exposé.
    assert "total_amount" not in billing
    assert "invoiced_amount" not in billing
    assert "lines" not in billing
    assert "prefix" not in str(overview["resources"])


def test_support_verifications_usage_and_webhooks_projections_strip_sensitive_data() -> None:
    """Vérifie l'absence totale de PII, CNI, clés crypto et query string webhook."""
    company = _create_company("proj")
    now = timezone.now()
    verification = Verification.objects.create(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        api_key_id=uuid.uuid4(),
        mode=VerificationMode.VERIFICATION,
        status=VerificationStatus.PROCESSING,
        processing_started_at=now,
        declared_data_encrypted="gAAAAAB-encrypted-pii-blob",
        declared_data_key_version=1,
        created_at=now,
        expires_at=now + timedelta(days=30),
    )
    VerificationDocument.objects.create(
        verification=verification,
        document_side=VerificationDocumentSide.FRONT,
        storage_key=f"private/cni/{uuid.uuid4().hex}.jpg",
        content_type="image/jpeg",
        size_bytes=12345,
        sha256="a" * 64,
    )
    usage = _create_usage(
        company,
        environment=APIKeyEnvironment.SANDBOX,
        occurred_at=now,
        is_simulated=True,
    )
    endpoint = _create_endpoint(
        company,
        url="https://user:pass@hooks.partner.tg:8443/callback?token=topsecret&sig=123#anchor",
    )
    delivery = _create_delivery(company, endpoint, status=WebhookDeliveryStatus.SUCCEEDED)

    v_filters = parse_support_verification_filters({"company_id": str(company.id)})
    verifs = list(list_support_verifications(v_filters))
    assert [v.id for v in verifs] == [verification.id]
    v_proj = serialize_support_verification(get_support_verification_detail(verification.id))
    assert v_proj["document_count"] == 1
    assert "declared_data_encrypted" not in v_proj
    assert "declared_data_key_version" not in v_proj
    assert "storage_key" not in v_proj
    assert "sha256" not in v_proj
    assert "documents" not in v_proj

    u_filters = parse_support_usage_filters(
        {"company_id": str(company.id), "is_simulated": "true"}
    )
    usage_rows = list(list_support_usage_records(u_filters))
    assert [u.id for u in usage_rows] == [usage.id]
    u_proj = serialize_support_usage_record(usage_rows[0])
    assert u_proj["is_simulated"] is True
    assert "idempotency_key" not in u_proj

    w_filters = parse_support_webhook_filters({"company_id": str(company.id)})
    deliveries = list(list_support_webhook_deliveries(w_filters))
    assert [d.id for d in deliveries] == [delivery.id]
    w_proj = serialize_support_webhook_delivery(get_support_webhook_delivery_detail(delivery.id))
    assert w_proj["endpoint_url"] == "https://hooks.partner.tg:8443/callback"
    assert "token" not in w_proj["endpoint_url"]
    assert "pass" not in w_proj["endpoint_url"]
    assert "secret_encrypted" not in w_proj
    assert "secret_key_version" not in w_proj
    assert "secret_prefix" not in w_proj


def test_replay_failed_webhook_delivery_guards_constraints_and_on_commit(
    django_capture_on_commit_callbacks,
) -> None:
    """Vérifie les gardes métier, contraintes PG CHECK, audit et enqueue on_commit du rejeu."""
    staff = _create_user("replay-agent")
    company = _create_company("replay", status=CompanyStatus.ACTIVE)
    endpoint = _create_endpoint(company, url="https://hooks.client.tg/wh?api_token=bad")

    failed_delivery = _create_delivery(
        company,
        endpoint,
        status=WebhookDeliveryStatus.FAILED,
        attempt_count=5,
        max_attempts=5,
    )
    succeeded_delivery = _create_delivery(
        company,
        endpoint,
        status=WebhookDeliveryStatus.SUCCEEDED,
        attempt_count=1,
        max_attempts=5,
    )

    with pytest.raises(InternalAdminValidationError):
        replay_failed_webhook_delivery(
            delivery_id=failed_delivery.id,
            actor_user=staff,
            reason="  ",
        )

    with pytest.raises(InternalAdminNotFoundError):
        replay_failed_webhook_delivery(delivery_id=uuid.uuid4(), actor_user=staff, reason="Test")

    with pytest.raises(InternalAdminConflictError, match="failed"):
        replay_failed_webhook_delivery(
            delivery_id=succeeded_delivery.id,
            actor_user=staff,
            reason="Test statut",
        )

    endpoint.is_active = False
    endpoint.save(update_fields=["is_active"])
    with pytest.raises(InternalAdminConflictError, match="inactif"):
        replay_failed_webhook_delivery(
            delivery_id=failed_delivery.id,
            actor_user=staff,
            reason="Test endpoint inactif",
        )
    endpoint.is_active = True
    endpoint.save(update_fields=["is_active"])

    company.status = CompanyStatus.CLOSED
    company.save(update_fields=["status"])
    with pytest.raises(InternalAdminConflictError, match="fermée"):
        replay_failed_webhook_delivery(
            delivery_id=failed_delivery.id,
            actor_user=staff,
            reason="Test entreprise fermée",
        )
    company.status = CompanyStatus.ACTIVE
    company.save(update_fields=["status"])

    with (
        patch(
            "apps.internal_admin.services.support_webhooks.enqueue_webhook_delivery"
        ) as mock_enqueue,
        django_capture_on_commit_callbacks(execute=True),
    ):
        replayed = replay_failed_webhook_delivery(
            delivery_id=failed_delivery.id,
            actor_user=staff,
            reason="Serveur client rétabli après panne DNS",
            request_id="req-replay-001",
        )

    replayed.refresh_from_db()
    assert replayed.status == WebhookDeliveryStatus.PENDING
    assert replayed.failed_at is None
    assert replayed.delivered_at is None
    assert replayed.next_retry_at is not None
    assert replayed.attempt_count == 5
    assert replayed.max_attempts == 6
    mock_enqueue.assert_called_once_with(failed_delivery.id)

    audit = AuditLog.objects.get(
        action=AuditAction.INTERNAL_SUPPORT_WEBHOOK_REPLAYED,
        target_id=failed_delivery.id,
    )
    assert audit.actor_user_id == staff.id
    assert audit.metadata["previous_attempts"] == 5
    assert audit.metadata["new_max_attempts"] == 6
    assert "api_token" not in str(audit.metadata)
