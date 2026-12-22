"""Validation stricte des filtres et requêtes cloisonnées pour la consommation (UTC).

Règle unique des bornes temporelles : intervalle semi-ouvert ``[from, to)`` en UTC.
- ``from`` est inclusif, ``to`` est exclusif ;
- une date seule ``YYYY-MM-DD`` vaut ``YYYY-MM-DDT00:00:00Z`` (pour ``from`` comme pour ``to``) ;
- un horodatage sans fuseau est interprété en UTC ; avec fuseau, il est converti en UTC.
Exemple : ``from=2026-04-01&to=2026-04-02`` couvre exactement la journée UTC du 1er avril.
"""

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.usage.exceptions import UsageValidationError
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageRecordQuerySet,
    UsageVerificationStatus,
)
from apps.verifications.models import VerificationComparisonResult, VerificationDocumentType

USAGE_GRANULARITY_DAY = "day"
USAGE_GRANULARITY_MONTH = "month"
USAGE_ALLOWED_GRANULARITIES: tuple[str, ...] = (
    USAGE_GRANULARITY_DAY,
    USAGE_GRANULARITY_MONTH,
)
# Plage maximale d'une série journalière (borne la taille de la réponse et le coût SQL).
USAGE_MAX_DAY_RANGE = timedelta(days=366)
# Période par défaut du résumé lorsque from et/ou to sont absents.
USAGE_DEFAULT_SUMMARY_PERIOD = timedelta(days=30)


@dataclass(frozen=True)
class UsageQueryFilters:
    """Filtres validés ; la période suit toujours la règle ``[date_from, date_to)`` en UTC."""

    date_from: datetime | None = None
    date_to: datetime | None = None
    environment: str | None = None
    verification_status: str | None = None
    billing_status: str | None = None
    operation_type: str | None = None
    document_type: str | None = None
    comparison_result: str | None = None
    api_key_id: uuid.UUID | None = None
    granularity: str = USAGE_GRANULARITY_DAY

    def to_metadata_dict(self) -> dict[str, str | None]:
        """Expose les filtres actifs sous forme sérialisable sans données sensibles."""
        return {
            "environment": self.environment,
            "verification_status": self.verification_status,
            "billing_status": self.billing_status,
            "operation_type": self.operation_type,
            "document_type": self.document_type,
            "comparison_result": self.comparison_result,
            "api_key_id": str(self.api_key_id) if self.api_key_id else None,
        }


def _clean_optional_str(raw_value: Any) -> str | None:
    """Nettoie un paramètre texte optionnel ; retourne None si absent ou vide."""
    if raw_value is None:
        return None
    if not isinstance(raw_value, str):
        raise UsageValidationError(
            "Format de paramètre de filtre invalide.",
            code="INVALID_USAGE_FILTER",
        )
    return raw_value.strip() or None


def _is_date_only_string(value: str) -> bool:
    """Indique si la chaîne ISO représente une date calendaire sans heure (YYYY-MM-DD)."""
    return len(value) == 10 and value.count("-") == 2


def _parse_iso_date(value: str, *, field_name: str) -> datetime:
    """Convertit une date seule en minuit UTC ou lève 400."""
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise UsageValidationError(
            f"Date ISO-8601 invalide pour le paramètre '{field_name}'.",
            code="INVALID_DATE_PARAMETER",
        ) from exc
    return datetime.combine(parsed, time.min, tzinfo=UTC)


def _parse_iso_datetime(value: str, *, field_name: str) -> datetime:
    """Convertit un horodatage ISO-8601 en UTC (sans fuseau = UTC) ou lève 400."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise UsageValidationError(
            f"Horodatage ISO-8601 invalide pour le paramètre '{field_name}'.",
            code="INVALID_DATE_PARAMETER",
        ) from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def parse_utc_bound(raw_value: Any, *, field_name: str) -> datetime | None:
    """Parse une borne ``from`` ou ``to`` (date seule ou horodatage) en datetime UTC."""
    cleaned = _clean_optional_str(raw_value)
    if cleaned is None:
        return None
    if _is_date_only_string(cleaned):
        return _parse_iso_date(cleaned, field_name=field_name)
    return _parse_iso_datetime(cleaned, field_name=field_name)


def _validate_period_order(date_from: datetime | None, date_to: datetime | None) -> None:
    """Refuse une période vide ou inversée : ``[from, to)`` exige ``from < to``."""
    if date_from is None or date_to is None:
        return
    if date_from >= date_to:
        raise UsageValidationError(
            "La borne 'from' doit être strictement antérieure à la borne 'to' ([from, to)).",
            code="INVALID_DATE_RANGE",
        )


def _parse_period(params: Mapping[str, Any]) -> dict[str, datetime | None]:
    """Parse et valide la période semi-ouverte ``[from, to)`` en UTC."""
    date_from = parse_utc_bound(params.get("from"), field_name="from")
    date_to = parse_utc_bound(params.get("to"), field_name="to")
    _validate_period_order(date_from, date_to)
    return {"date_from": date_from, "date_to": date_to}


def _validate_choice(
    raw_value: Any,
    *,
    allowed: Sequence[str],
    field_name: str,
) -> str | None:
    """Valide une valeur énumérée optionnelle ou lève UsageValidationError (400)."""
    cleaned = _clean_optional_str(raw_value)
    if cleaned is None:
        return None
    if cleaned not in allowed:
        raise UsageValidationError(
            f"Valeur invalide pour le paramètre '{field_name}'.",
            code="INVALID_USAGE_FILTER",
        )
    return cleaned


def _validate_uuid(raw_value: Any, *, field_name: str) -> uuid.UUID | None:
    """Valide un UUID optionnel ou lève UsageValidationError (400)."""
    cleaned = _clean_optional_str(raw_value)
    if cleaned is None:
        return None
    try:
        return uuid.UUID(cleaned)
    except ValueError as exc:
        raise UsageValidationError(
            f"Le paramètre '{field_name}' doit être un UUID valide.",
            code="INVALID_USAGE_FILTER",
        ) from exc


def _resolve_environment_filter(
    raw_environment: Any,
    *,
    fixed_environment: str | None,
) -> str | None:
    """Valide l'environnement demandé ; impose celui de la clé API sur la surface B2B."""
    parsed_env = _validate_choice(
        raw_environment,
        allowed=APIKeyEnvironment.values,
        field_name="environment",
    )
    if fixed_environment is None:
        return parsed_env
    if parsed_env is not None and parsed_env != fixed_environment:
        raise UsageValidationError(
            "Le filtre 'environment' ne correspond pas à l'environnement de la clé API.",
            code="INVALID_USAGE_FILTER",
        )
    return fixed_environment


def _parse_outcome_filters(params: Mapping[str, Any]) -> dict[str, str | None]:
    """Parse les filtres de résultat : statut terminal, billing_status et comparaison."""
    return {
        "verification_status": _validate_choice(
            params.get("verification_status"),
            allowed=UsageVerificationStatus.values,
            field_name="verification_status",
        ),
        "billing_status": _validate_choice(
            params.get("billing_status"),
            allowed=UsageBillingStatus.values,
            field_name="billing_status",
        ),
        "comparison_result": _validate_choice(
            params.get("comparison_result"),
            allowed=VerificationComparisonResult.values,
            field_name="comparison_result",
        ),
    }


def _parse_operation_filters(params: Mapping[str, Any]) -> dict[str, Any]:
    """Parse les filtres d'opération : type d'opération, type de document et clé API."""
    return {
        "operation_type": _validate_choice(
            params.get("operation_type"),
            allowed=UsageOperationType.values,
            field_name="operation_type",
        ),
        "document_type": _validate_choice(
            params.get("document_type"),
            allowed=VerificationDocumentType.values,
            field_name="document_type",
        ),
        "api_key_id": _validate_uuid(params.get("api_key_id"), field_name="api_key_id"),
    }


def parse_usage_filters(
    params: Mapping[str, Any],
    *,
    fixed_environment: str | None = None,
) -> UsageQueryFilters:
    """Parse et valide les filtres communs (période ``[from, to)`` UTC incluse).

    ``fixed_environment`` (surface B2B) impose l'environnement de la clé API.
    """
    environment = _resolve_environment_filter(
        params.get("environment"),
        fixed_environment=fixed_environment,
    )
    return UsageQueryFilters(
        environment=environment,
        **_parse_period(params),
        **_parse_outcome_filters(params),
        **_parse_operation_filters(params),
    )


def _apply_default_summary_period(
    filters: UsageQueryFilters,
    *,
    now: datetime,
) -> UsageQueryFilters:
    """Complète une période partielle : to par défaut = maintenant, from = to - 30 jours."""
    date_to = filters.date_to or now.astimezone(UTC)
    date_from = filters.date_from or (date_to - USAGE_DEFAULT_SUMMARY_PERIOD)
    _validate_period_order(date_from, date_to)
    return replace(filters, date_from=date_from, date_to=date_to)


def _validate_granularity_range(filters: UsageQueryFilters) -> None:
    """Limite la série journalière à 366 jours pour borner la réponse (400 sinon)."""
    if filters.granularity != USAGE_GRANULARITY_DAY:
        return
    if filters.date_from is None or filters.date_to is None:
        return
    if filters.date_to - filters.date_from > USAGE_MAX_DAY_RANGE:
        raise UsageValidationError(
            "La période ne peut pas dépasser 366 jours avec granularity=day "
            "(utilisez granularity=month).",
            code="USAGE_RANGE_TOO_LARGE",
        )


def parse_usage_summary_filters(
    params: Mapping[str, Any],
    *,
    fixed_environment: str | None = None,
    now: datetime | None = None,
) -> UsageQueryFilters:
    """Parse les filtres du résumé : granularité, période par défaut et plage maximale."""
    granularity = _validate_choice(
        params.get("granularity"),
        allowed=USAGE_ALLOWED_GRANULARITIES,
        field_name="granularity",
    )
    filters = parse_usage_filters(params, fixed_environment=fixed_environment)
    filters = replace(filters, granularity=granularity or USAGE_GRANULARITY_DAY)
    filters = _apply_default_summary_period(filters, now=now or timezone.now())
    _validate_granularity_range(filters)
    return filters


def _apply_period_filters(
    queryset: UsageRecordQuerySet,
    filters: UsageQueryFilters,
) -> UsageRecordQuerySet:
    """Applique la période semi-ouverte ``[from, to)`` sur occurred_at."""
    if filters.date_from is not None:
        queryset = queryset.filter(occurred_at__gte=filters.date_from)
    if filters.date_to is not None:
        queryset = queryset.filter(occurred_at__lt=filters.date_to)
    return queryset


def _apply_attribute_filters(
    queryset: UsageRecordQuerySet,
    filters: UsageQueryFilters,
) -> UsageRecordQuerySet:
    """Applique les filtres d'égalité non vides (environnement, statuts, opération, clé)."""
    lookups = {
        "environment": filters.environment,
        "verification_status": filters.verification_status,
        "billing_status": filters.billing_status,
        "operation_type": filters.operation_type,
        "document_type": filters.document_type,
        "comparison_result": filters.comparison_result,
        "api_key_id": filters.api_key_id,
    }
    active = {field: value for field, value in lookups.items() if value is not None}
    return queryset.filter(**active)


def build_usage_queryset(
    *,
    company_id: uuid.UUID,
    filters: UsageQueryFilters,
) -> UsageRecordQuerySet:
    """Construit un QuerySet strictement cloisonné sur l'entreprise et les filtres validés."""
    queryset = UsageRecord.objects.for_company(company_id)
    queryset = _apply_period_filters(queryset, filters)
    return _apply_attribute_filters(queryset, filters)


def list_usage_records(
    *,
    company_id: uuid.UUID,
    filters: UsageQueryFilters,
) -> UsageRecordQuerySet:
    """Retourne les UsageRecord filtrés du tenant avec tri déterministe pour pagination."""
    queryset = build_usage_queryset(company_id=company_id, filters=filters)
    return queryset.order_by("-occurred_at", "-created_at", "-id")
