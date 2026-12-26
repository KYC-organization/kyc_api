"""Utilitaires partagés : validation UTC [from, to), URLs sûres, audit et accès DB."""

import logging
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.models import Company
from apps.internal_admin.exceptions import (
    InternalAdminNotFoundError,
    InternalAdminValidationError,
)
from apps.usage.exceptions import UsageValidationError
from apps.usage.services.queries import (
    USAGE_ALLOWED_GRANULARITIES,
    USAGE_DEFAULT_SUMMARY_PERIOD,
    USAGE_GRANULARITY_DAY,
    USAGE_MAX_DAY_RANGE,
    parse_utc_bound,
)

logger = logging.getLogger(__name__)

INTERNAL_DEFAULT_PERIOD: timedelta = USAGE_DEFAULT_SUMMARY_PERIOD
INTERNAL_MAX_DAY_RANGE: timedelta = USAGE_MAX_DAY_RANGE
INTERNAL_GRANULARITY_DAY: str = USAGE_GRANULARITY_DAY
INTERNAL_ALLOWED_GRANULARITIES: tuple[str, ...] = USAGE_ALLOWED_GRANULARITIES


def clean_optional_str(raw_value: Any) -> str | None:
    """Nettoie un paramètre texte optionnel ; retourne None si absent ou vide."""
    if raw_value is None:
        return None
    if not isinstance(raw_value, str):
        raise InternalAdminValidationError(
            "Format de paramètre de filtre invalide.",
            code="INVALID_INTERNAL_ADMIN_FILTER",
        )
    return raw_value.strip() or None


def parse_internal_utc_bound(raw_value: Any, *, field_name: str) -> datetime | None:
    """Réutilise le parseur UTC de apps.usage en traduisant vers InternalAdmin."""
    try:
        return parse_utc_bound(raw_value, field_name=field_name)
    except UsageValidationError as exc:
        raise InternalAdminValidationError(exc.message, code=exc.code) from exc


def parse_optional_enum(
    raw_value: Any,
    *,
    allowed: Sequence[str] | frozenset[str],
    field_name: str,
    code: str = "INVALID_INTERNAL_ADMIN_FILTER",
) -> str | None:
    """Valide une valeur énumérée optionnelle contre une liste blanche explicite."""
    cleaned = clean_optional_str(raw_value)
    if cleaned is None:
        return None
    if cleaned not in allowed:
        raise InternalAdminValidationError(
            f"Valeur invalide pour le paramètre '{field_name}'.",
            code=code,
        )
    return cleaned


def parse_optional_uuid(
    raw_value: Any,
    *,
    field_name: str,
    code: str = "INVALID_INTERNAL_ADMIN_FILTER",
) -> uuid.UUID | None:
    """Parse un identifiant UUID optionnel ou lève 400."""
    cleaned = clean_optional_str(raw_value)
    if cleaned is None:
        return None
    try:
        return uuid.UUID(cleaned)
    except ValueError as exc:
        raise InternalAdminValidationError(
            f"UUID invalide pour le paramètre '{field_name}'.",
            code=code,
        ) from exc


def parse_optional_bool(
    raw_value: Any,
    *,
    field_name: str,
    code: str = "INVALID_INTERNAL_ADMIN_FILTER",
) -> bool | None:
    """Parse un paramètre booléen optionnel ('true'/'false') ou lève 400."""
    if isinstance(raw_value, bool):
        return raw_value
    cleaned = clean_optional_str(raw_value)
    if cleaned is None:
        return None
    lowered = cleaned.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    raise InternalAdminValidationError(
        f"Booléen invalide pour le paramètre '{field_name}'.",
        code=code,
    )


def parse_granularity(raw_value: Any) -> str:
    """Valide la granularité temporelle UTC ('day' par défaut ou 'month')."""
    parsed = parse_optional_enum(
        raw_value,
        allowed=INTERNAL_ALLOWED_GRANULARITIES,
        field_name="granularity",
        code="INVALID_GRANULARITY",
    )
    return parsed or INTERNAL_GRANULARITY_DAY


def validate_period_bounds(
    date_from: datetime | None,
    date_to: datetime | None,
    *,
    enforce_max_range: bool,
) -> None:
    """Applique la règle stricte from < to en UTC et le plafond optionnel de 366 jours."""
    if date_from is None or date_to is None:
        return
    if date_from >= date_to:
        raise InternalAdminValidationError(
            "La borne 'from' doit être strictement antérieure à 'to' (intervalle [from, to)).",
            code="INVALID_INTERNAL_ADMIN_PERIOD",
        )
    if enforce_max_range and (date_to - date_from) > INTERNAL_MAX_DAY_RANGE:
        raise InternalAdminValidationError(
            "La plage demandée dépasse le plafond maximal de 366 jours UTC.",
            code="INTERNAL_ADMIN_RANGE_TOO_LARGE",
        )


def resolve_internal_period_bounds(
    query: Mapping[str, Any],
    *,
    default_period: bool,
    enforce_max_range: bool,
) -> tuple[datetime | None, datetime | None]:
    """Parse et valide la période UTC [from, to) avec 30 jours par défaut si demandé."""
    date_from = parse_internal_utc_bound(query.get("from"), field_name="from")
    date_to = parse_internal_utc_bound(query.get("to"), field_name="to")

    if default_period:
        if date_to is None:
            date_to = timezone.now()
        if date_from is None:
            date_from = date_to - INTERNAL_DEFAULT_PERIOD

    validate_period_bounds(date_from, date_to, enforce_max_range=enforce_max_range)
    return date_from, date_to


def sanitize_webhook_url_for_support(raw_url: str) -> str:
    """Retire systématiquement query string, fragments et éventuels identifiants d'URL."""
    if not raw_url:
        return ""
    parsed = urlsplit(raw_url.strip())
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def get_company_or_404(company_id: uuid.UUID) -> Company:
    """Récupère une entreprise par UUID ou lève 404."""
    company = Company.objects.filter(pk=company_id).first()
    if company is None:
        raise InternalAdminNotFoundError(
            "Entreprise introuvable.",
            code="COMPANY_NOT_FOUND",
        )
    return company


def record_internal_admin_audit(
    *,
    action: AuditAction,
    actor_user: Any,
    company: Company | uuid.UUID | None,
    target_type: str,
    target: Any,
    metadata: Mapping[str, Any] | None = None,
    request_id: str = "",
) -> AuditLog:
    """Enregistre un événement d'audit interne avec acteur utilisateur."""
    return record_audit_event(
        action=action,
        actor_type=AuditActorType.USER,
        actor_user=actor_user,
        company=company,
        target_type=target_type,
        target=target,
        outcome=AuditOutcome.SUCCESS,
        metadata=metadata,
        request_id=request_id,
    )
