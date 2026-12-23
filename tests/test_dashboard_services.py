"""Tests Lot 2 Phase 8 : services Dashboard (summary, verifications, activity, exports)."""

import csv
import io
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services import create_api_key, revoke_api_key
from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog, AuditOutcome
from apps.audit_logs.services import record_audit_event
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
from apps.dashboard.exceptions import (
    DashboardExportLimitError,
    DashboardNotFoundError,
    DashboardValidationError,
)
from apps.dashboard.services import exports as exports_service
from apps.dashboard.services.activity import (
    list_dashboard_activity,
    parse_dashboard_activity_filters,
    sanitize_activity_metadata,
)
from apps.dashboard.services.exports import (
    export_usage_report,
    export_verifications_report,
    parse_export_format,
    sanitize_csv_cell,
)
from apps.dashboard.services.summary import build_dashboard_summary
from apps.dashboard.services.verifications import (
    get_dashboard_verification,
    list_dashboard_verifications,
    parse_dashboard_verification_filters,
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
    VerificationComparisonResult,
    VerificationDocumentType,
    VerificationMode,
    VerificationStatus,
)
from apps.webhooks.models import WebhookEndpoint

_FORBIDDEN_KEYS = frozenset(
    {
        "last_name",
        "first_names",
        "date_of_birth",
        "document_number",
        "mrz",
        "declared_data",
        "declared_data_encrypted",
        "storage_key",
        "sha256",
        "price",
        "unit_price",
        "amount",
        "currency",
        "tax",
        "cost",
    }
)


def _collect_keys(payload: Any) -> set[str]:
    """Collecte récursivement toutes les clés d'un arbre JSON."""
    keys: set[str] = set()
    if isinstance(payload, dict):
        for key, value in payload.items():
            keys.add(str(key))
            keys.update(_collect_keys(value))
    elif isinstance(payload, list):
        for item in payload:
            keys.update(_collect_keys(item))
    return keys


def _create_company_and_owner(prefix: str) -> tuple[Company, User]:
    """Crée une entreprise, ses rôles système et son Owner actif."""
    suffix = uuid.uuid4().hex[:8]
    company = Company.objects.create(
        name=f"DashSvc {prefix}-{suffix}",
        slug=f"ds-{prefix}-{suffix}",
        status=CompanyStatus.ACTIVE,
    )
    roles = create_tenant_system_roles(company)
    owner = User.objects.create_user(
        email=f"owner-{prefix}-{suffix}@sikaid.tg",
        password="StrongPass!2026",
        is_active=True,
        is_email_verified=True,
    )
    Membership.objects.create(
        company=company,
        user=owner,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    return company, owner


def _seed_verification(
    company: Company,
    *,
    created_at: datetime,
    environment: str = APIKeyEnvironment.LIVE,
    status: str = VerificationStatus.COMPLETED,
    mode: str = VerificationMode.VERIFICATION,
    comparison_result: str = VerificationComparisonResult.MATCH,
    error_code: str = "",
    external_reference: str = "",
    api_key_id: uuid.UUID | None = None,
    is_simulated: bool = False,
) -> Verification:
    """Crée une Verification synthétique cohérente avec les contraintes CHECK PostgreSQL."""
    is_completed = status == VerificationStatus.COMPLETED
    is_failed = status == VerificationStatus.FAILED
    effective_comp = (
        comparison_result
        if is_completed and mode == VerificationMode.VERIFICATION
        else ""
    )
    effective_error = (error_code or "ENGINE_TIMEOUT") if is_failed else ""
    return Verification.objects.create(
        company=company,
        environment=environment,
        api_key_id=api_key_id or uuid.uuid4(),
        mode=mode,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        external_reference=external_reference,
        status=status,
        comparison_result=effective_comp,
        error_code=effective_error,
        engine_metadata={"is_simulated": is_simulated} if is_completed else {},
        processing_started_at=created_at if status != VerificationStatus.PENDING else None,
        completed_at=created_at if is_completed else None,
        failed_at=created_at if is_failed else None,
        created_at=created_at,
        expires_at=created_at + timedelta(days=30),
    )


def _seed_usage(
    company: Company,
    *,
    occurred_at: datetime,
    environment: str = APIKeyEnvironment.LIVE,
    verification_status: str = UsageVerificationStatus.COMPLETED,
    billing_status: str = UsageBillingStatus.COUNTED,
    is_simulated: bool = False,
) -> UsageRecord:
    """Crée un UsageRecord synthétique valide en UTC."""
    verif_id = uuid.uuid4()
    return UsageRecord.objects.create(
        company=company,
        environment=environment,
        verification_id=verif_id,
        api_key_id=uuid.uuid4(),
        idempotency_key=f"verification:{verif_id}:terminal",
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        verification_status=verification_status,
        comparison_result=VerificationComparisonResult.MATCH
        if verification_status == UsageVerificationStatus.COMPLETED
        else "",
        error_code="ENGINE_DOWN" if verification_status == UsageVerificationStatus.FAILED else "",
        is_simulated=is_simulated,
        units=1,
        billing_status=billing_status,
        occurred_at=occurred_at,
    )


@pytest.mark.django_db
def test_dashboard_summary_utc_bounds_isolation_and_resources() -> None:
    """summary combine verifications, usage et resources en UTC [from, to) sans PII ni prix."""
    company_a, owner_a = _create_company_and_owner("sum-a")
    company_b, _ = _create_company_and_owner("sum-b")

    inside = datetime(2026, 4, 15, 10, 0, tzinfo=UTC)
    exact_start = datetime(2026, 4, 1, 0, 0, tzinfo=UTC)
    exact_end = datetime(2026, 5, 1, 0, 0, tzinfo=UTC)

    _seed_verification(
        company_a,
        created_at=exact_start,
        comparison_result=VerificationComparisonResult.MATCH,
    )
    _seed_verification(
        company_a,
        created_at=inside,
        comparison_result=VerificationComparisonResult.MISMATCH,
    )
    _seed_verification(company_a, created_at=inside, status=VerificationStatus.FAILED)
    _seed_verification(
        company_a,
        created_at=inside,
        environment=APIKeyEnvironment.SANDBOX,
        status=VerificationStatus.PENDING,
    )
    # Borne supérieure exclusive : ne doit pas être incluse.
    _seed_verification(company_a, created_at=exact_end)
    # Entreprise B : jamais visible par A.
    _seed_verification(company_b, created_at=inside)

    _seed_usage(company_a, occurred_at=inside, environment=APIKeyEnvironment.LIVE)
    _seed_usage(
        company_a,
        occurred_at=inside,
        environment=APIKeyEnvironment.SANDBOX,
        billing_status=UsageBillingStatus.NOT_COUNTED,
        is_simulated=True,
    )
    _seed_usage(company_a, occurred_at=exact_end, environment=APIKeyEnvironment.LIVE)

    # Ressources : 1 clé active live, 1 clé révoquée live, 1 webhook actif live, 1 inactif.
    create_api_key(
        company=company_a,
        actor=owner_a,
        name="Active Live",
        environment=APIKeyEnvironment.LIVE,
        scope_codes=["verifications:read"],
    )
    revoked = create_api_key(
        company=company_a,
        actor=owner_a,
        name="Revoked Live",
        environment=APIKeyEnvironment.LIVE,
        scope_codes=["verifications:read"],
    )
    revoke_api_key(company=company_a, actor=owner_a, api_key=revoked.api_key)

    WebhookEndpoint.objects.create(
        company=company_a,
        environment=APIKeyEnvironment.LIVE,
        url="https://hooks.example.com/active",
        subscribed_events=["verification.completed"],
        secret_encrypted="enc",
        secret_key_version=1,
        secret_prefix="whsec_1",
        is_active=True,
    )
    WebhookEndpoint.objects.create(
        company=company_a,
        environment=APIKeyEnvironment.LIVE,
        url="https://hooks.example.com/disabled",
        subscribed_events=["verification.completed"],
        secret_encrypted="enc",
        secret_key_version=1,
        secret_prefix="whsec_2",
        is_active=False,
    )

    summary = build_dashboard_summary(
        company=company_a,
        query={
            "from": "2026-04-01",
            "to": "2026-05-01",
            "environment": "live",
            "granularity": "day",
        },
    )
    assert summary["timezone"] == "UTC"
    assert summary["verifications"]["totals"]["total"] == 3
    assert summary["verifications"]["totals"]["completed"] == 2
    assert summary["verifications"]["totals"]["failed"] == 1
    assert summary["verifications"]["totals"]["match"] == 1
    assert summary["verifications"]["totals"]["mismatch"] == 1
    assert summary["usage"]["totals"]["counted_units"] == 1
    assert summary["resources"] == {
        "active_members": 1,
        "active_api_keys": 1,
        "active_webhook_endpoints": 1,
    }
    assert len(summary["verifications"]["timeseries"]) == 2
    assert _collect_keys(summary).isdisjoint(_FORBIDDEN_KEYS)

    # Plafond 366 jours pour granularity=day.
    with pytest.raises(DashboardValidationError) as exc_info:
        build_dashboard_summary(
            company=company_a,
            query={"from": "2025-01-01", "to": "2026-01-03", "granularity": "day"},
        )
    assert exc_info.value.code == "DASHBOARD_RANGE_TOO_LARGE"


@pytest.mark.django_db
def test_dashboard_verifications_filters_and_cross_tenant_not_found() -> None:
    """Filtres complets UTC et 404 strict sur un verification_id d'une autre entreprise."""
    company_a, _ = _create_company_and_owner("ver-a")
    company_b, _ = _create_company_and_owner("ver-b")
    when = datetime(2026, 4, 12, 8, 0, tzinfo=UTC)
    key_id = uuid.uuid4()

    v_match = _seed_verification(
        company_a,
        created_at=when,
        environment=APIKeyEnvironment.LIVE,
        comparison_result=VerificationComparisonResult.MATCH,
        external_reference="ref-ok-01",
        api_key_id=key_id,
    )
    _seed_verification(
        company_a,
        created_at=when,
        environment=APIKeyEnvironment.SANDBOX,
        comparison_result=VerificationComparisonResult.MISMATCH,
        external_reference="ref-other",
    )
    v_other = _seed_verification(company_b, created_at=when)

    filters = parse_dashboard_verification_filters(
        {
            "environment": "live",
            "comparison_result": "match",
            "api_key_id": str(key_id),
            "external_reference": "ref-ok-01",
            "from": "2026-04-12",
            "to": "2026-04-13",
        }
    )
    rows = list(list_dashboard_verifications(company=company_a, filters=filters))
    assert [row.id for row in rows] == [v_match.id]

    found = get_dashboard_verification(company=company_a, verification_id=v_match.id)
    assert found.id == v_match.id
    with pytest.raises(DashboardNotFoundError):
        get_dashboard_verification(company=company_a, verification_id=v_other.id)


@pytest.mark.django_db
def test_dashboard_activity_whitelist_excludes_internal_staff_and_keeps_system() -> None:
    """activity exclut internal/auth/mfa et le staff interne mais préserve SYSTEM/API_KEY."""
    company_a, owner_a = _create_company_and_owner("act-a")
    company_b, owner_b = _create_company_and_owner("act-b")
    staff_user = User.objects.create_user(
        email=f"staff-{uuid.uuid4().hex[:6]}@sikaid.tg",
        password="StrongPass!2026",
        is_active=True,
    )
    staff_role = Role.objects.get(code="internal_super_admin", scope=RBACScope.INTERNAL)
    InternalRoleAssignment.objects.create(
        user=staff_user,
        role=staff_role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )

    # Événements tenant légitimes (USER owner, SYSTEM NULL actor, API_KEY NULL actor_user_id).
    ev_user = record_audit_event(
        action=AuditAction.API_KEY_CREATED,
        actor_type=AuditActorType.USER,
        actor_user=owner_a,
        company=company_a,
        outcome=AuditOutcome.SUCCESS,
        metadata={"environment": "live", "email": "hidden@sikaid.tg", "ip_address": "1.2.3.4"},
        ip_address="198.51.100.1",
        user_agent="SecretUA/1.0",
    )
    ev_system = record_audit_event(
        action=AuditAction.VERIFICATION_COMPLETED,
        actor_type=AuditActorType.SYSTEM,
        company=company_a,
        outcome=AuditOutcome.SUCCESS,
        metadata={"environment": "live"},
    )
    ev_apikey = record_audit_event(
        action=AuditAction.VERIFICATION_CREATED,
        actor_type=AuditActorType.API_KEY,
        actor_api_key=uuid.uuid4(),
        company=company_a,
        outcome=AuditOutcome.SUCCESS,
        metadata={"environment": "live"},
    )
    # Exclusions : staff interne (même company.suspended), auth, internal et company_b.
    record_audit_event(
        action=AuditAction.COMPANY_SUSPENDED,
        actor_type=AuditActorType.USER,
        actor_user=staff_user,
        company=company_a,
        outcome=AuditOutcome.SUCCESS,
    )
    record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_type=AuditActorType.USER,
        actor_user=owner_a,
        company=company_a,
        outcome=AuditOutcome.SUCCESS,
    )
    record_audit_event(
        action=AuditAction.INTERNAL_ROLE_ASSIGNED,
        actor_type=AuditActorType.USER,
        actor_user=staff_user,
        company=company_a,
        outcome=AuditOutcome.SUCCESS,
    )
    record_audit_event(
        action=AuditAction.API_KEY_AUTH_FAILED,
        actor_type=AuditActorType.SYSTEM,
        company=company_a,
        outcome=AuditOutcome.DENIED,
    )
    record_audit_event(
        action=AuditAction.API_KEY_CREATED,
        actor_type=AuditActorType.USER,
        actor_user=owner_b,
        company=company_b,
        outcome=AuditOutcome.SUCCESS,
    )

    filters = parse_dashboard_activity_filters({})
    qs = list_dashboard_activity(company=company_a, filters=filters)
    ids = set(qs.values_list("id", flat=True))
    assert ids == {ev_user.id, ev_system.id, ev_apikey.id}

    cleaned = sanitize_activity_metadata(ev_user.metadata)
    assert cleaned == {"environment": "live"}

    with pytest.raises(DashboardValidationError) as exc_info:
        parse_dashboard_activity_filters({"action": "internal.role_assigned"})
    assert exc_info.value.code == "INVALID_ACTIVITY_ACTION"


def test_csv_injection_sanitization_and_export_format_param() -> None:
    """Neutralise toutes les formules tableur même précédées d'espaces et lit export_format."""
    dangerous_values = (
        "=1+1",
        "+cmd|'/C calc'",
        "-2+3",
        "@SUM(A1)",
        "\tcmd",
        "\rcmd",
        "  =HYPERLINK()",
    )
    for dangerous in dangerous_values:
        result = sanitize_csv_cell(dangerous)
        assert result.startswith("'")
    assert sanitize_csv_cell("normal-ref") == "normal-ref"
    assert sanitize_csv_cell(None) == ""
    assert sanitize_csv_cell(True) == "true"

    # Le paramètre DRF 'format' est ignoré au profit de 'export_format'.
    assert parse_export_format({"format": "xml"}) == "csv"
    assert parse_export_format({"export_format": "json"}) == "json"
    with pytest.raises(DashboardValidationError) as exc_info:
        parse_export_format({"export_format": "xlsx"})
    assert exc_info.value.code == "INVALID_EXPORT_FORMAT"


@pytest.mark.django_db
def test_exports_csv_json_audit_and_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Vérifie exports CSV/JSON sans PII, protection CSV injection, plafond et AuditLog."""
    company, owner = _create_company_and_owner("exp")
    when = timezone.now() - timedelta(days=1)

    _seed_verification(
        company,
        created_at=when,
        external_reference="=HYPERLINK('http://evil')",
        status=VerificationStatus.FAILED,
        error_code="+ERR_CODE",
    )
    _seed_usage(company, occurred_at=when)

    csv_verif = export_verifications_report(
        company=company,
        actor_user=owner,
        query={"export_format": "csv"},
        request_id="req-exp-1",
    )
    parsed_csv = list(csv.DictReader(io.StringIO(csv_verif.payload.decode("utf-8"))))
    assert len(parsed_csv) == 1
    assert parsed_csv[0]["external_reference"].startswith("'=")
    assert parsed_csv[0]["error_code"].startswith("'+")
    assert set(parsed_csv[0].keys()).isdisjoint(_FORBIDDEN_KEYS)

    json_usage = export_usage_report(
        company=company,
        actor_user=owner,
        query={"export_format": "json"},
        request_id="req-exp-2",
    )
    usage_doc = json.loads(json_usage.payload.decode("utf-8"))
    assert usage_doc["dataset"] == "usage"
    assert usage_doc["row_count"] == 1
    assert _collect_keys(usage_doc).isdisjoint(_FORBIDDEN_KEYS)

    # Journalisation AuditLog dashboard.report_exported sans PII ni contenu exporté.
    logs = list(
        AuditLog.objects.filter(
            company_id=company.id,
            action=AuditAction.DASHBOARD_REPORT_EXPORTED,
        ).order_by("created_at")
    )
    assert len(logs) == 2
    assert logs[0].metadata["dataset"] == "verifications"
    assert logs[0].metadata["export_format"] == "csv"
    assert logs[0].metadata["row_count"] == 1
    assert logs[1].metadata["dataset"] == "usage"
    assert logs[1].metadata["export_format"] == "json"

    # Plafond de 366 jours même avec granularity=month sur export_usage_report.
    with pytest.raises(DashboardValidationError) as range_exc:
        export_usage_report(
            company=company,
            actor_user=owner,
            query={"from": "2024-01-01", "to": "2026-01-01", "granularity": "month"},
        )
    assert range_exc.value.code in {"USAGE_RANGE_TOO_LARGE", "DASHBOARD_RANGE_TOO_LARGE"}

    # Plafond de lignes vérifié avec [:EXPORT_MAX_ROWS + 1].
    _seed_verification(company, created_at=when)
    _seed_verification(company, created_at=when)
    monkeypatch.setattr(exports_service, "EXPORT_MAX_ROWS", 2)
    with pytest.raises(DashboardExportLimitError) as limit_exc:
        export_verifications_report(
            company=company,
            actor_user=owner,
            query={"export_format": "csv"},
        )
    assert limit_exc.value.code == "EXPORT_LIMIT_EXCEEDED"
