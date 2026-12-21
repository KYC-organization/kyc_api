"""Couche service pour l'enregistrement d'événements d'audit assainis et validés par UUID."""

import uuid
from collections.abc import Mapping
from datetime import date, datetime
from typing import Any, Protocol, runtime_checkable

from apps.audit_logs.models import (
    AuditAction,
    AuditActorType,
    AuditLog,
    AuditOutcome,
)

REDACTED_VALUE = "[REDACTED]"
MAX_USER_AGENT_LENGTH = 512
MAX_REQUEST_ID_LENGTH = 128

# Liste blanche explicite pour les champs d'e-mail haché (jamais d'e-mail en clair).
ALLOWED_METADATA_KEYS = frozenset({"email_sha256", "email_hash"})

SENSITIVE_EXACT_KEYS = frozenset({"email", "raw_email"})
SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "key",
    "code",
    "authorization",
    "cookie",
    "credential",
    "otp",
    "totp",
    "pepper",
    "cni",
)


class _ModelStateProtocol(Protocol):
    """Sous-ensemble minimal de ModelState Django requis pour vérifier la persistance."""

    adding: bool


@runtime_checkable
class PersistedEntity(Protocol):
    """Protocole pour tout modèle Django persisté exposant une clé primaire UUID."""

    id: uuid.UUID
    _state: _ModelStateProtocol


def _is_sensitive_key(key: str) -> bool:
    """Retourne True lorsqu'une clé de métadonnée peut contenir des secrets ou PII brutes."""
    normalized = str(key).strip().lower()
    if normalized in ALLOWED_METADATA_KEYS:
        return False
    if normalized in SENSITIVE_EXACT_KEYS:
        return True
    return any(part in normalized for part in SENSITIVE_KEY_PARTS)


def _sanitize_value(value: Any) -> Any:
    """Assainit récursivement les mappings/séquences et convertit les UUID/dates."""
    if isinstance(value, Mapping):
        return sanitize_audit_metadata(value)
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def sanitize_audit_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    """Retourne une copie JSON sûre des métadonnées avec masquage récursif des clés sensibles."""
    if not metadata:
        return {}

    sanitized: dict[str, Any] = {}
    for raw_key, raw_value in metadata.items():
        key = str(raw_key)
        if _is_sensitive_key(key):
            sanitized[key] = REDACTED_VALUE
        else:
            sanitized[key] = _sanitize_value(raw_value)
    return sanitized


def _extract_persisted_uuid(
    entity: PersistedEntity | uuid.UUID | None,
    *,
    label: str,
) -> uuid.UUID | None:
    """Extrait et valide un UUID à partir d'une entité persistée ou d'un UUID explicite."""
    if entity is None:
        return None
    if isinstance(entity, uuid.UUID):
        return entity

    state = getattr(entity, "_state", None)
    if state is None or getattr(state, "adding", True) is not False:
        raise ValueError(f"{label} must be persisted before recording an audit event.")

    entity_id = getattr(entity, "id", None)
    if not isinstance(entity_id, uuid.UUID):
        raise ValueError(f"{label}.id must be a valid UUID.")
    return entity_id


def _validate_choice(
    value: str,
    enum_cls: type[AuditAction | AuditActorType | AuditOutcome],
) -> str:
    """Valide qu'une chaîne appartient à l'énumération TextChoices attendue."""
    if value not in enum_cls.values:
        raise ValueError(f"Invalid {enum_cls.__name__} value: {value!r}.")
    return str(value)


def record_audit_event(
    *,
    action: AuditAction | str,
    actor_type: AuditActorType | str,
    outcome: AuditOutcome | str,
    actor_user: PersistedEntity | uuid.UUID | None = None,
    actor_api_key: PersistedEntity | uuid.UUID | None = None,
    company: PersistedEntity | uuid.UUID | None = None,
    target_type: str = "",
    target: PersistedEntity | uuid.UUID | None = None,
    metadata: Mapping[str, Any] | None = None,
    ip_address: str | None = None,
    user_agent: str = "",
    request_id: str = "",
) -> AuditLog:
    """Valide les entrées, assainit récursivement les métadonnées et ajoute un AuditLog."""
    validated_action = _validate_choice(action, AuditAction)
    validated_actor_type = _validate_choice(actor_type, AuditActorType)
    validated_outcome = _validate_choice(outcome, AuditOutcome)

    return AuditLog.objects.create(
        company_id=_extract_persisted_uuid(company, label="company"),
        actor_type=validated_actor_type,
        actor_user_id=_extract_persisted_uuid(actor_user, label="actor_user"),
        actor_api_key_id=_extract_persisted_uuid(actor_api_key, label="actor_api_key"),
        action=validated_action,
        target_type=target_type[:64],
        target_id=_extract_persisted_uuid(target, label="target"),
        outcome=validated_outcome,
        metadata=sanitize_audit_metadata(metadata),
        ip_address=ip_address,
        user_agent=(user_agent or "")[:MAX_USER_AGENT_LENGTH],
        request_id=(request_id or "")[:MAX_REQUEST_ID_LENGTH],
    )
