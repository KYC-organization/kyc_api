"""Tests Lot 3 : filtres validés, règle [from, to) UTC et agrégations sans PII."""

import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from apps.api_keys.models import APIKeyEnvironment
from apps.companies.models import Company, CompanyStatus
from apps.usage.exceptions import UsageValidationError
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageVerificationStatus,
)
from apps.usage.services.aggregations import USAGE_AGGREGATION_TIMEZONE, build_usage_summary
from apps.usage.services.queries import (
    USAGE_GRANULARITY_DAY,
    USAGE_GRANULARITY_MONTH,
    list_usage_records,
    parse_usage_filters,
    parse_usage_summary_filters,
)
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
_WINDOW_APRIL_2026 = {"from": "2026-03-01", "to": "2026-05-01"}


def _create_company(suffix: str) -> Company:
    """Crée une entreprise active isolée pour les tests d'agrégation."""
    return Company.objects.create(
        name=f"Usage Agg Co {suffix}",
        slug=f"usage-agg-{suffix}-{uuid.uuid4().hex[:6]}",
        status=CompanyStatus.ACTIVE,
    )


def _seed_record(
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


def _collect_dict_keys(node: Any) -> set[str]:
    """Parcourt récursivement une structure JSON pour collecter toutes ses clés."""
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            found.add(str(key))
            found.update(_collect_dict_keys(value))
    elif isinstance(node, list):
        for item in node:
            found.update(_collect_dict_keys(item))
    return found


def _summary(company: Company, params: dict[str, str]) -> dict[str, Any]:
    """Construit un résumé via le parseur de filtres du résumé."""
    return build_usage_summary(
        company_id=company.id,
        filters=parse_usage_summary_filters(params),
    )


def test_parse_usage_filters_normalizes_utc_and_validates_choices() -> None:
    """Normalise les bornes en UTC, valide énumérations, UUID et fixed_environment."""
    key_id = uuid.uuid4()
    parsed = parse_usage_summary_filters(
        {
            "from": "2026-04-01",
            "to": "2026-04-02",
            "environment": "live",
            "verification_status": "completed",
            "billing_status": "counted",
            "operation_type": "document_verification",
            "document_type": "national_id",
            "comparison_result": "match",
            "api_key_id": str(key_id),
            "granularity": "month",
        }
    )
    # Règle [from, to) : une date seule vaut minuit UTC pour les deux bornes.
    assert parsed.date_from == datetime(2026, 4, 1, 0, 0, tzinfo=UTC)
    assert parsed.date_to == datetime(2026, 4, 2, 0, 0, tzinfo=UTC)
    assert parsed.api_key_id == key_id
    assert parsed.granularity == USAGE_GRANULARITY_MONTH

    # Un horodatage avec décalage (+02:00) est converti en UTC ; sans fuseau, il est en UTC.
    tz_parsed = parse_usage_filters(
        {"from": "2026-04-02T01:30:00+02:00", "to": "2026-04-02T03:00:00"}
    )
    assert tz_parsed.date_from == datetime(2026, 4, 1, 23, 30, tzinfo=UTC)
    assert tz_parsed.date_to == datetime(2026, 4, 2, 3, 0, tzinfo=UTC)

    # fixed_environment (surface B2B) impose son environnement et rejette toute divergence.
    b2b_filters = parse_usage_filters({}, fixed_environment=APIKeyEnvironment.SANDBOX)
    assert b2b_filters.environment == APIKeyEnvironment.SANDBOX
    with pytest.raises(UsageValidationError) as env_exc:
        parse_usage_filters(
            {"environment": APIKeyEnvironment.LIVE},
            fixed_environment=APIKeyEnvironment.SANDBOX,
        )
    assert env_exc.value.http_status == 400


@pytest.mark.parametrize(
    "params",
    [
        {"from": "not-a-date"},
        {"to": "2026-02-31"},
        {"from": "2026-04-02", "to": "2026-04-01"},
        # Période vide [t, t) refusée.
        {"from": "2026-04-02T12:00:00Z", "to": "2026-04-02T12:00:00Z"},
        {"environment": "staging"},
        {"verification_status": "pending"},
        {"billing_status": "free"},
        {"operation_type": "selfie_check"},
        {"document_type": "driver_license"},
        {"comparison_result": "unknown"},
        {"api_key_id": "not-a-uuid"},
        {"granularity": "hour"},
    ],
)
def test_parse_usage_summary_filters_rejects_invalid_values_with_400(
    params: dict[str, str],
) -> None:
    """Chaque paramètre invalide lève explicitement UsageValidationError (400)."""
    with pytest.raises(UsageValidationError) as exc_info:
        parse_usage_summary_filters(params)
    assert exc_info.value.http_status == 400


def test_summary_default_period_and_day_range_limit() -> None:
    """Période par défaut de 30 jours et plafond de 366 jours pour granularity=day."""
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
    defaults = parse_usage_summary_filters({}, now=now)
    assert defaults.date_to == now
    assert defaults.date_from == datetime(2026, 5, 16, 12, 0, tzinfo=UTC)

    # 366 jours exactement : accepté.
    ok = parse_usage_summary_filters({"from": "2025-01-01", "to": "2026-01-02"})
    assert ok.granularity == USAGE_GRANULARITY_DAY

    # 367 jours en granularity=day : 400 explicite.
    with pytest.raises(UsageValidationError) as exc_info:
        parse_usage_summary_filters({"from": "2025-01-01", "to": "2026-01-03"})
    assert exc_info.value.code == "USAGE_RANGE_TOO_LARGE"
    assert exc_info.value.http_status == 400

    # Même plage en granularity=month : acceptée.
    monthly = parse_usage_summary_filters(
        {"from": "2025-01-01", "to": "2026-01-03", "granularity": "month"}
    )
    assert monthly.granularity == USAGE_GRANULARITY_MONTH


@pytest.mark.django_db
def test_usage_summary_totals_and_all_breakdowns_without_pii_or_prices() -> None:
    """Calcule totaux et ventilations complètes sans aucune PII ni donnée tarifaire."""
    company = _create_company("summary")
    t0 = datetime(2026, 4, 10, 10, 0, tzinfo=UTC)
    _seed_record(
        company,
        occurred_at=t0,
        comparison_result=VerificationComparisonResult.MATCH,
    )
    _seed_record(
        company,
        occurred_at=t0,
        operation_type=UsageOperationType.DOCUMENT_EXTRACTION,
    )
    _seed_record(
        company,
        occurred_at=t0,
        verification_status=UsageVerificationStatus.FAILED,
        error_code="PROCESSING_TIMEOUT",
        billing_status=UsageBillingStatus.PENDING_RULE,
    )
    _seed_record(
        company,
        occurred_at=t0,
        environment=APIKeyEnvironment.SANDBOX,
        comparison_result=VerificationComparisonResult.MISMATCH,
        is_simulated=True,
        billing_status=UsageBillingStatus.NOT_COUNTED,
    )

    summary = _summary(company, _WINDOW_APRIL_2026)

    assert summary["timezone"] == USAGE_AGGREGATION_TIMEZONE
    assert summary["granularity"] == USAGE_GRANULARITY_DAY
    assert summary["period"] == {
        "from": "2026-03-01T00:00:00+00:00",
        "to": "2026-05-01T00:00:00+00:00",
    }
    assert summary["totals"] == {
        "total_records": 4,
        "total_units": 4,
        "counted_units": 2,
        "not_counted_units": 1,
        "pending_rule_units": 1,
        "completed_records": 3,
        "failed_records": 1,
        "simulated_records": 1,
    }
    by_env = {row["key"]: row for row in summary["by_environment"]}
    assert (by_env["live"]["units"], by_env["live"]["counted_units"]) == (3, 2)
    assert by_env["live"]["pending_rule_units"] == 1
    assert by_env["sandbox"]["not_counted_units"] == 1

    by_status = {row["key"]: row["records"] for row in summary["by_verification_status"]}
    assert by_status == {"completed": 3, "failed": 1}
    by_billing = {row["key"]: row["units"] for row in summary["by_billing_status"]}
    assert by_billing == {"counted": 2, "not_counted": 1, "pending_rule": 1}
    by_op = {row["key"]: row["records"] for row in summary["by_operation_type"]}
    assert by_op == {"document_extraction": 1, "document_verification": 3}
    by_doc = {row["key"]: row["records"] for row in summary["by_document_type"]}
    assert by_doc == {"national_id": 4}
    # comparison_result exclut les valeurs vides (extractions et échecs).
    by_comp = {row["key"]: row["records"] for row in summary["by_comparison_result"]}
    assert by_comp == {"match": 1, "mismatch": 1}

    assert _collect_dict_keys(summary).isdisjoint(_FORBIDDEN_PII_AND_PRICING_KEYS)


@pytest.mark.django_db
def test_half_open_interval_rule_for_date_only_and_full_timestamps() -> None:
    """Règle [from, to) : from inclusif, to exclusif, en date seule comme en horodatage."""
    company = _create_company("half-open")
    _seed_record(company, occurred_at=datetime(2026, 3, 31, 23, 59, 59, tzinfo=UTC))
    _seed_record(company, occurred_at=datetime(2026, 4, 1, 0, 0, 0, tzinfo=UTC))
    _seed_record(company, occurred_at=datetime(2026, 4, 1, 23, 30, tzinfo=UTC))
    _seed_record(company, occurred_at=datetime(2026, 4, 2, 0, 0, 0, tzinfo=UTC))

    # Date seule : [2026-04-01T00:00Z, 2026-04-02T00:00Z) -> exactement la journée du 1er avril.
    day_only = parse_usage_filters({"from": "2026-04-01", "to": "2026-04-02"})
    assert list_usage_records(company_id=company.id, filters=day_only).count() == 2

    # Horodatages complets : 00:00:00Z inclus, 23:30:00Z exclu.
    full_ts = parse_usage_filters(
        {"from": "2026-04-01T00:00:00Z", "to": "2026-04-01T23:30:00Z"}
    )
    assert list_usage_records(company_id=company.id, filters=full_ts).count() == 1

    # Fuseau +02:00 : 2026-04-02T01:30+02:00 == 2026-04-01T23:30Z (inclus en borne from).
    offset = parse_usage_filters({"from": "2026-04-02T01:30:00+02:00"})
    assert list_usage_records(company_id=company.id, filters=offset).count() == 2


@pytest.mark.django_db
def test_usage_timeseries_utc_day_and_month_boundaries() -> None:
    """Les séries temporelles day/month découpent strictement aux frontières UTC."""
    company = _create_company("utc-bounds")
    _seed_record(company, occurred_at=datetime(2026, 3, 31, 23, 45, tzinfo=UTC))
    _seed_record(company, occurred_at=datetime(2026, 4, 1, 0, 15, tzinfo=UTC))
    _seed_record(company, occurred_at=datetime(2026, 4, 1, 23, 30, tzinfo=UTC))
    _seed_record(
        company,
        occurred_at=datetime(2026, 4, 2, 0, 30, tzinfo=UTC),
        verification_status=UsageVerificationStatus.FAILED,
        error_code="PROCESSING_TIMEOUT",
        billing_status=UsageBillingStatus.PENDING_RULE,
    )

    day_summary = _summary(company, {**_WINDOW_APRIL_2026, "granularity": "day"})
    assert [(row["period"], row["units"]) for row in day_summary["timeseries"]] == [
        ("2026-03-31", 1),
        ("2026-04-01", 2),
        ("2026-04-02", 1),
    ]
    assert day_summary["timeseries"][2]["failed_records"] == 1
    assert day_summary["timeseries"][2]["pending_rule_units"] == 1

    month_summary = _summary(company, {**_WINDOW_APRIL_2026, "granularity": "month"})
    assert [(row["period"], row["units"]) for row in month_summary["timeseries"]] == [
        ("2026-03", 1),
        ("2026-04", 3),
    ]


@pytest.mark.django_db
def test_usage_queries_enforce_tenant_environment_key_isolation_and_empty_range() -> None:
    """Isolation stricte par entreprise, environnement, clé API et plage vide sans None."""
    company_a = _create_company("tenant-a")
    company_b = _create_company("tenant-b")
    key_a1 = uuid.uuid4()
    when = datetime(2026, 4, 15, 12, 0, tzinfo=UTC)
    rec_a_live = _seed_record(company_a, occurred_at=when, api_key_id=key_a1)
    _seed_record(
        company_a,
        occurred_at=when,
        environment=APIKeyEnvironment.SANDBOX,
        billing_status=UsageBillingStatus.NOT_COUNTED,
    )
    _seed_record(company_b, occurred_at=when)

    # Entreprise A en mode B2B live : ne voit ni la sandbox de A, ni le live de B.
    b2b_live = parse_usage_filters({}, fixed_environment=APIKeyEnvironment.LIVE)
    records = list(list_usage_records(company_id=company_a.id, filters=b2b_live))
    assert [rec.id for rec in records] == [rec_a_live.id]

    by_key = _summary(company_a, {**_WINDOW_APRIL_2026, "api_key_id": str(key_a1)})
    assert by_key["totals"]["total_records"] == 1
    assert by_key["totals"]["counted_units"] == 1

    # Plage vide : compteurs entiers à 0 (jamais None) et listes vides.
    empty = _summary(company_a, {"from": "2030-01-01", "to": "2030-02-01"})
    assert set(empty["totals"].values()) == {0}
    for key in (
        "by_environment",
        "by_verification_status",
        "by_billing_status",
        "by_operation_type",
        "by_document_type",
        "by_comparison_result",
        "timeseries",
    ):
        assert empty[key] == []
