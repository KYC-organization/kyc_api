"""Utilitaires partagés des services de facturation : Decimal strict, UTC et audit."""

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import PersistedEntity, record_audit_event
from apps.billing.exceptions import BillingValidationError

MONEY_QUANTIZER = Decimal("0.01")
DEFAULT_STATEMENT_DAYS = 30
MAX_PERIOD_DAYS = 366
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


def to_decimal(value: Any, *, label: str) -> Decimal:
    """Convertit en Decimal en refusant strictement float, bool et valeurs non finies."""
    if isinstance(value, bool):
        raise BillingValidationError(f"Le champ '{label}' ne peut pas être un booléen.")
    if isinstance(value, float):
        raise BillingValidationError(
            f"Le champ '{label}' doit être fourni en Decimal, int ou str (float interdit)."
        )
    if isinstance(value, Decimal):
        result = value
    elif isinstance(value, (int, str)):
        try:
            result = Decimal(value)
        except InvalidOperation as exc:
            raise BillingValidationError(f"Valeur décimale invalide pour '{label}'.") from exc
    else:
        raise BillingValidationError(f"Type invalide pour '{label}'.")
    if not result.is_finite():
        raise BillingValidationError(f"Le champ '{label}' doit être un nombre fini.")
    return result


def quantize_money(amount: Decimal) -> Decimal:
    """Arrondit un montant monétaire à 2 décimales selon ROUND_HALF_UP."""
    return amount.quantize(MONEY_QUANTIZER, rounding=ROUND_HALF_UP)


def normalize_currency(currency: str) -> str:
    """Valide et retourne un code devise ISO-4217 sur 3 lettres majuscules."""
    cleaned = (currency or "").strip().upper()
    if not _CURRENCY_RE.match(cleaned):
        raise BillingValidationError(
            "Le code devise doit comporter exactement 3 lettres majuscules (ex. XOF)."
        )
    return cleaned


def ensure_utc(value: datetime, *, label: str) -> datetime:
    """Exige un datetime timezone-aware et le convertit en UTC."""
    if value is None or timezone.is_naive(value):
        raise BillingValidationError(
            f"Le champ '{label}' doit être un horodatage aware avec fuseau horaire (UTC)."
        )
    return value.astimezone(UTC)


def validate_period_bounds(
    period_start: datetime,
    period_end: datetime,
    *,
    max_days: int = MAX_PERIOD_DAYS,
) -> tuple[datetime, datetime]:
    """Valide un intervalle UTC semi-ouvert [period_start, period_end) borné."""
    start_utc = ensure_utc(period_start, label="period_start")
    end_utc = ensure_utc(period_end, label="period_end")
    if end_utc <= start_utc:
        raise BillingValidationError("period_end doit être strictement postérieur à period_start.")
    if end_utc - start_utc > timedelta(days=max_days):
        raise BillingValidationError(
            f"La période ne peut pas dépasser {max_days} jours."
        )
    return start_utc, end_utc


def resolve_default_period(
    period_start: datetime | None,
    period_end: datetime | None,
    *,
    default_days: int = DEFAULT_STATEMENT_DAYS,
) -> tuple[datetime, datetime]:
    """Applique la période UTC par défaut (30 derniers jours) puis valide les bornes."""
    resolved_end = ensure_utc(period_end, label="period_end") if period_end else timezone.now()
    if period_start is None:
        resolved_start = resolved_end - timedelta(days=default_days)
    else:
        resolved_start = ensure_utc(period_start, label="period_start")
    return validate_period_bounds(resolved_start, resolved_end)


def periods_overlap(
    start_a: datetime,
    end_a: datetime | None,
    start_b: datetime,
    end_b: datetime | None,
) -> bool:
    """Retourne True si [start_a, end_a) et [start_b, end_b) se chevauchent en UTC."""
    a_before_b_end = end_b is None or start_a < end_b
    b_before_a_end = end_a is None or start_b < end_a
    return a_before_b_end and b_before_a_end


def record_billing_audit(
    *,
    action: AuditAction,
    actor_user: PersistedEntity | None,
    company: PersistedEntity | None,
    target_type: str,
    target: PersistedEntity | None,
    metadata: Mapping[str, Any],
    request_id: str = "",
) -> None:
    """Journalise une mutation de facturation sans PII (acteur user ou system)."""
    actor_type = AuditActorType.USER if actor_user is not None else AuditActorType.SYSTEM
    record_audit_event(
        action=action,
        actor_type=actor_type,
        outcome=AuditOutcome.SUCCESS,
        actor_user=actor_user,
        company=company,
        target_type=target_type,
        target=target,
        metadata=metadata,
        request_id=request_id,
    )
