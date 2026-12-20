"""Service layer for recording sanitized, UUID-validated append-only audit events."""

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

# Explicit allowlist for hashed email fields (never raw emails).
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
    """Minimal subset of Django ModelState needed to verify persistence."""

    adding: bool


@runtime_checkable
class PersistedEntity(Protocol):
    """Protocol for any persisted Django model exposing a UUID primary key."""

    id: uuid.UUID
    _state: _ModelStateProtocol


def _is_sensitive_key(key: str) -> bool:
    """Return True when a metadata key may carry credentials, tokens, or raw PII."""
    normalized = str(key).strip().lower()
    if normalized in ALLOWED_METADATA_KEYS:
        return False
    if normalized in SENSITIVE_EXACT_KEYS:
        return True
    return any(part in normalized for part in SENSITIVE_KEY_PARTS)


def _sanitize_value(value: Any) -> Any:
    """Recursively sanitize nested mappings/sequences and coerce UUID/date values."""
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
    """Return a JSON-safe copy of metadata with sensitive keys recursively redacted."""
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
    """Extract and validate a UUID from a persisted entity or explicit UUID."""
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
    """Validate that a string belongs to the expected TextChoices enumeration."""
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
    """Validate inputs, sanitize metadata recursively, and append an AuditLog entry."""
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
