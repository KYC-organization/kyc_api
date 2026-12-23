"""Service d'export borné CSV/JSON sans PII ni prix, protégé contre la CSV injection."""

import csv
import io
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.models import Company
from apps.dashboard.exceptions import DashboardExportLimitError, DashboardValidationError
from apps.dashboard.services.common import parse_optional_enum, validate_period_bounds
from apps.dashboard.services.verifications import (
    list_dashboard_verifications,
    parse_dashboard_verification_filters,
)
from apps.usage.exceptions import UsageValidationError
from apps.usage.models import UsageRecord
from apps.usage.services.queries import list_usage_records, parse_usage_summary_filters
from apps.users.models import User
from apps.verifications.models import Verification, VerificationMode, VerificationStatus

EXPORT_FORMAT_CSV = "csv"
EXPORT_FORMAT_JSON = "json"
EXPORT_ALLOWED_FORMATS: tuple[str, ...] = (EXPORT_FORMAT_CSV, EXPORT_FORMAT_JSON)
EXPORT_MAX_ROWS = 5000

_CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r", "\n")

VERIFICATION_EXPORT_COLUMNS: tuple[str, ...] = (
    "id",
    "environment",
    "mode",
    "document_type",
    "country",
    "status",
    "comparison_result",
    "error_code",
    "is_simulated",
    "external_reference",
    "processing_attempts",
    "documents_purged_at",
    "created_at",
    "processing_started_at",
    "completed_at",
    "failed_at",
    "expires_at",
)

USAGE_EXPORT_COLUMNS: tuple[str, ...] = (
    "id",
    "environment",
    "verification_id",
    "api_key_id",
    "operation_type",
    "document_type",
    "country",
    "verification_status",
    "comparison_result",
    "error_code",
    "is_simulated",
    "units",
    "billing_status",
    "occurred_at",
    "created_at",
)


@dataclass(frozen=True)
class DashboardExportResult:
    """Résultat binaire prêt à renvoyer en réponse HTTP de téléchargement."""

    export_format: str
    content_type: str
    filename: str
    payload: bytes
    row_count: int


def parse_export_format(query: Mapping[str, Any]) -> str:
    """Lit et valide export_format (jamais 'format' qui entre en conflit avec DRF)."""
    parsed = parse_optional_enum(
        query.get("export_format"),
        allowed=EXPORT_ALLOWED_FORMATS,
        field_name="export_format",
        code="INVALID_EXPORT_FORMAT",
    )
    return parsed or EXPORT_FORMAT_CSV


def sanitize_csv_cell(value: Any) -> str:
    """Neutralise toute formule tableur potentielle (CSV injection) même après espaces."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()

    text = str(value)
    if not text:
        return ""
    # Vérifie le caractère initial brut ET après espaces de tête pour bloquer ' =1+1'.
    if text[0] in _CSV_FORMULA_PREFIXES or text.lstrip(" ")[0:1] in _CSV_FORMULA_PREFIXES:
        return f"'{text}"
    return text


def _serialize_json_value(value: Any) -> Any:
    """Convertit les dates et UUID en représentations JSON stables en UTC."""
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def _format_optional_datetime(value: datetime | None) -> str | None:
    """Formate un horodatage optionnel en ISO-8601 UTC."""
    return value.astimezone(UTC).isoformat() if value is not None else None


def _project_verification_row(verification: Verification) -> dict[str, Any]:
    """Projette un dossier de vérification sans PII, image, storage_key ni sha256."""
    is_completed = verification.status == VerificationStatus.COMPLETED
    is_verification_mode = verification.mode == VerificationMode.VERIFICATION
    metadata = verification.engine_metadata or {}
    is_simulated = (
        bool(metadata["is_simulated"])
        if is_completed and "is_simulated" in metadata
        else None
    )
    comparison_result = (
        (verification.comparison_result or None)
        if is_completed and is_verification_mode
        else None
    )
    return {
        "id": str(verification.id),
        "environment": verification.environment,
        "mode": verification.mode,
        "document_type": verification.document_type,
        "country": verification.country,
        "status": verification.status,
        "comparison_result": comparison_result,
        "error_code": verification.error_code or None,
        "is_simulated": is_simulated,
        "external_reference": verification.external_reference,
        "processing_attempts": verification.processing_attempts,
        "documents_purged_at": _format_optional_datetime(verification.documents_purged_at),
        "created_at": _format_optional_datetime(verification.created_at),
        "processing_started_at": _format_optional_datetime(verification.processing_started_at),
        "completed_at": _format_optional_datetime(verification.completed_at),
        "failed_at": _format_optional_datetime(verification.failed_at),
        "expires_at": _format_optional_datetime(verification.expires_at),
    }


def _project_usage_row(record: UsageRecord) -> dict[str, Any]:
    """Projette un UsageRecord sans PII ni information tarifaire."""
    return {
        "id": str(record.id),
        "environment": record.environment,
        "verification_id": str(record.verification_id),
        "api_key_id": str(record.api_key_id),
        "operation_type": record.operation_type,
        "document_type": record.document_type,
        "country": record.country,
        "verification_status": record.verification_status,
        "comparison_result": record.comparison_result or None,
        "error_code": record.error_code or None,
        "is_simulated": record.is_simulated,
        "units": record.units,
        "billing_status": record.billing_status,
        "occurred_at": _format_optional_datetime(record.occurred_at),
        "created_at": _format_optional_datetime(record.created_at),
    }


def _fetch_bounded_rows(queryset: Any) -> list[Any]:
    """Charge au plus EXPORT_MAX_ROWS + 1 lignes pour vérifier le plafond sans OOM."""
    rows = list(queryset[: EXPORT_MAX_ROWS + 1])
    if len(rows) > EXPORT_MAX_ROWS:
        raise DashboardExportLimitError(
            f"L'export dépasse le plafond autorisé de {EXPORT_MAX_ROWS} lignes. "
            "Réduisez la période UTC ou affinez vos filtres.",
            code="EXPORT_LIMIT_EXCEEDED",
        )
    return rows


def _render_csv(rows: Sequence[dict[str, Any]], columns: Sequence[str]) -> bytes:
    """Sérialise les lignes en CSV UTF-8 avec protection anti-CSV-injection."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([sanitize_csv_cell(row.get(col)) for col in columns])
    return buffer.getvalue().encode("utf-8")


def _render_json(
    *,
    dataset: str,
    date_from: datetime | None,
    date_to: datetime | None,
    rows: Sequence[dict[str, Any]],
) -> bytes:
    """Sérialise les lignes en JSON structuré UTF-8 sans PII ni prix."""
    document = {
        "dataset": dataset,
        "timezone": "UTC",
        "period": {
            "from": _format_optional_datetime(date_from),
            "to": _format_optional_datetime(date_to),
        },
        "row_count": len(rows),
        "results": [
            {key: _serialize_json_value(value) for key, value in row.items()}
            for row in rows
        ],
    }
    return json.dumps(document, ensure_ascii=False).encode("utf-8")


def _build_export_result(
    *,
    dataset: str,
    export_format: str,
    rows: Sequence[dict[str, Any]],
    columns: Sequence[str],
    date_from: datetime | None,
    date_to: datetime | None,
) -> DashboardExportResult:
    """Assemble le payload binaire, le Content-Type et le nom de fichier sûr."""
    stamp = datetime.now(tz=UTC).strftime("%Y%m%dT%H%M%SZ")
    if export_format == EXPORT_FORMAT_CSV:
        return DashboardExportResult(
            export_format=EXPORT_FORMAT_CSV,
            content_type="text/csv; charset=utf-8",
            filename=f"sikaid-{dataset}-{stamp}.csv",
            payload=_render_csv(rows, columns),
            row_count=len(rows),
        )
    return DashboardExportResult(
        export_format=EXPORT_FORMAT_JSON,
        content_type="application/json; charset=utf-8",
        filename=f"sikaid-{dataset}-{stamp}.json",
        payload=_render_json(dataset=dataset, date_from=date_from, date_to=date_to, rows=rows),
        row_count=len(rows),
    )


def _record_export_audit(
    *,
    company: Company,
    actor_user: User,
    dataset: str,
    export_format: str,
    row_count: int,
    date_from: datetime | None,
    date_to: datetime | None,
    filters_meta: dict[str, str | None],
    request_id: str,
) -> None:
    """Journalise l'export dans AuditLog sans contenu exporté ni donnée personnelle."""
    record_audit_event(
        action=AuditAction.DASHBOARD_REPORT_EXPORTED,
        actor_type=AuditActorType.USER,
        actor_user=actor_user,
        company=company,
        target_type="dashboard_export",
        outcome=AuditOutcome.SUCCESS,
        metadata={
            "dataset": dataset,
            "export_format": export_format,
            "row_count": row_count,
            "period_from": _format_optional_datetime(date_from),
            "period_to": _format_optional_datetime(date_to),
            "filters": filters_meta,
        },
        request_id=request_id,
    )


def _finalize_export_report(
    *,
    company: Company,
    actor_user: User,
    dataset: str,
    export_format: str,
    rows: Sequence[dict[str, Any]],
    columns: Sequence[str],
    date_from: datetime | None,
    date_to: datetime | None,
    filters_meta: dict[str, str | None],
    request_id: str,
) -> DashboardExportResult:
    """Construit le résultat binaire puis journalise l'export sans contenu ni PII."""
    result = _build_export_result(
        dataset=dataset,
        export_format=export_format,
        rows=rows,
        columns=columns,
        date_from=date_from,
        date_to=date_to,
    )
    _record_export_audit(
        company=company,
        actor_user=actor_user,
        dataset=dataset,
        export_format=export_format,
        row_count=result.row_count,
        date_from=date_from,
        date_to=date_to,
        filters_meta=filters_meta,
        request_id=request_id,
    )
    return result


def export_verifications_report(
    *,
    company: Company,
    actor_user: User,
    query: Mapping[str, Any],
    request_id: str = "",
) -> DashboardExportResult:
    """Exporte les vérifications filtrées (CSV/JSON, max 5 000 lignes, UTC ``[from, to)``)."""
    export_format = parse_export_format(query)
    filters = parse_dashboard_verification_filters(
        query,
        default_period=True,
        enforce_max_range=True,
    )
    raw_rows = _fetch_bounded_rows(list_dashboard_verifications(company=company, filters=filters))
    projected = [_project_verification_row(item) for item in raw_rows]
    return _finalize_export_report(
        company=company,
        actor_user=actor_user,
        dataset="verifications",
        export_format=export_format,
        rows=projected,
        columns=VERIFICATION_EXPORT_COLUMNS,
        date_from=filters.date_from,
        date_to=filters.date_to,
        filters_meta=filters.to_metadata_dict(),
        request_id=request_id,
    )


def export_usage_report(
    *,
    company: Company,
    actor_user: User,
    query: Mapping[str, Any],
    request_id: str = "",
) -> DashboardExportResult:
    """Exporte les UsageRecord filtrés (CSV/JSON, max 5 000 lignes, UTC ``[from, to)``)."""
    export_format = parse_export_format(query)
    try:
        filters = parse_usage_summary_filters(query)
    except UsageValidationError as exc:
        raise DashboardValidationError(exc.message, code=exc.code) from exc
    # Applique toujours le plafond d'export de 366 jours (même si granularity=month).
    validate_period_bounds(filters.date_from, filters.date_to, enforce_max_range=True)

    raw_rows = _fetch_bounded_rows(list_usage_records(company_id=company.id, filters=filters))
    projected = [_project_usage_row(item) for item in raw_rows]
    return _finalize_export_report(
        company=company,
        actor_user=actor_user,
        dataset="usage",
        export_format=export_format,
        rows=projected,
        columns=USAGE_EXPORT_COLUMNS,
        date_from=filters.date_from,
        date_to=filters.date_to,
        filters_meta=filters.to_metadata_dict(),
        request_id=request_id,
    )
