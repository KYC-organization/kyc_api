"""Validation partagée des filtres et bornes temporelles UTC ``[from, to)`` du Dashboard."""

import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from django.utils import timezone

from apps.dashboard.exceptions import DashboardValidationError
from apps.usage.exceptions import UsageValidationError
from apps.usage.services.queries import (
    USAGE_ALLOWED_GRANULARITIES,
    USAGE_DEFAULT_SUMMARY_PERIOD,
    USAGE_GRANULARITY_DAY,
    USAGE_MAX_DAY_RANGE,
    parse_utc_bound,
)

DASHBOARD_DEFAULT_PERIOD: timedelta = USAGE_DEFAULT_SUMMARY_PERIOD
DASHBOARD_MAX_RANGE: timedelta = USAGE_MAX_DAY_RANGE
DASHBOARD_GRANULARITY_DAY: str = USAGE_GRANULARITY_DAY
DASHBOARD_ALLOWED_GRANULARITIES: tuple[str, ...] = USAGE_ALLOWED_GRANULARITIES


def clean_optional_str(raw_value: Any) -> str | None:
    """Nettoie un paramètre texte optionnel ; retourne None si absent ou vide."""
    if raw_value is None:
        return None
    if not isinstance(raw_value, str):
        raise DashboardValidationError(
            "Format de paramètre de filtre invalide.",
            code="INVALID_DASHBOARD_FILTER",
        )
    return raw_value.strip() or None


def parse_dashboard_utc_bound(raw_value: Any, *, field_name: str) -> datetime | None:
    """Réutilise le parseur UTC de apps.usage en traduisant l'erreur vers Dashboard."""
    try:
        return parse_utc_bound(raw_value, field_name=field_name)
    except UsageValidationError as exc:
        raise DashboardValidationError(exc.message, code=exc.code) from exc


def parse_optional_enum(
    raw_value: Any,
    *,
    allowed: Sequence[str] | frozenset[str],
    field_name: str,
    code: str = "INVALID_DASHBOARD_FILTER",
) -> str | None:
    """Valide une valeur énumérée optionnelle contre une liste blanche explicite."""
    cleaned = clean_optional_str(raw_value)
    if cleaned is None:
        return None
    if cleaned not in allowed:
        raise DashboardValidationError(
            f"Valeur invalide pour le paramètre '{field_name}'.",
            code=code,
        )
    return cleaned


def parse_optional_uuid(
    raw_value: Any,
    *,
    field_name: str,
    code: str = "INVALID_DASHBOARD_FILTER",
) -> uuid.UUID | None:
    """Parse un identifiant UUID optionnel ou lève 400."""
    cleaned = clean_optional_str(raw_value)
    if cleaned is None:
        return None
    try:
        return uuid.UUID(cleaned)
    except ValueError as exc:
        raise DashboardValidationError(
            f"UUID invalide pour le paramètre '{field_name}'.",
            code=code,
        ) from exc


def parse_granularity(raw_value: Any) -> str:
    """Valide la granularité temporelle UTC (day par défaut ou month)."""
    parsed = parse_optional_enum(
        raw_value,
        allowed=DASHBOARD_ALLOWED_GRANULARITIES,
        field_name="granularity",
        code="INVALID_GRANULARITY",
    )
    return parsed or DASHBOARD_GRANULARITY_DAY


def validate_period_bounds(
    date_from: datetime | None,
    date_to: datetime | None,
    *,
    enforce_max_range: bool,
) -> None:
    """Applique la règle stricte ``from < to`` en UTC et le plafond optionnel de 366 jours."""
    if date_from is not None and date_to is not None:
        if date_from >= date_to:
            raise DashboardValidationError(
                "La borne 'from' doit être strictement antérieure à 'to' (intervalle [from, to)).",
                code="INVALID_DASHBOARD_PERIOD",
            )
        if enforce_max_range and (date_to - date_from) > DASHBOARD_MAX_RANGE:
            raise DashboardValidationError(
                "La plage demandée dépasse le plafond maximal de 366 jours UTC.",
                code="DASHBOARD_RANGE_TOO_LARGE",
            )


def resolve_period_bounds(
    query: Mapping[str, Any],
    *,
    default_period: bool,
    enforce_max_range: bool,
) -> tuple[datetime | None, datetime | None]:
    """Parse et valide la période ``[from, to)`` en UTC avec 30 jours par défaut si demandé."""
    date_from = parse_dashboard_utc_bound(query.get("from"), field_name="from")
    date_to = parse_dashboard_utc_bound(query.get("to"), field_name="to")

    if default_period:
        if date_to is None:
            date_to = timezone.now()
        if date_from is None:
            date_from = date_to - DASHBOARD_DEFAULT_PERIOD

    validate_period_bounds(date_from, date_to, enforce_max_range=enforce_max_range)
    return date_from, date_to
