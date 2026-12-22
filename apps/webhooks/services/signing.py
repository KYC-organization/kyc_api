"""Signature HMAC-SHA256 et vérification anti-rejeu des payloads webhook SikaID."""

import hashlib
import hmac
import json
import time
import uuid
from collections.abc import Mapping
from typing import Any

HEADER_EVENT = "X-SikaID-Event"
HEADER_DELIVERY_ID = "X-SikaID-Delivery-Id"
HEADER_TIMESTAMP = "X-SikaID-Timestamp"
HEADER_SIGNATURE = "X-SikaID-Signature"
SIGNATURE_VERSION = "v1"
DEFAULT_TIMESTAMP_TOLERANCE_SECONDS = 300
WEBHOOK_USER_AGENT = "SikaID-Webhooks/1.0"


def serialize_webhook_payload(payload: Mapping[str, Any]) -> bytes:
    """Sérialise un payload webhook en JSON canonique UTF-8 déterministe."""
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def compute_webhook_signature(
    *,
    raw_body: bytes,
    secret: str,
    timestamp: int,
) -> str:
    """Calcule la signature hexadécimale HMAC-SHA256 sur '{timestamp}.{raw_body}'."""
    signed_content = f"{timestamp}.".encode("ascii") + raw_body
    return hmac.new(
        secret.encode("utf-8"),
        signed_content,
        hashlib.sha256,
    ).hexdigest()


def format_signature_header(*, timestamp: int, signature_hex: str) -> str:
    """Formate l'en-tête canonique X-SikaID-Signature au format 't=<ts>,v1=<hex>'."""
    return f"t={timestamp},{SIGNATURE_VERSION}={signature_hex}"


def build_signed_webhook_headers(
    *,
    event_type: str,
    delivery_id: uuid.UUID,
    raw_body: bytes,
    secret: str,
    timestamp: int | None = None,
) -> dict[str, str]:
    """Construit l'ensemble des en-têtes HTTP signés pour une requête webhook sortante."""
    effective_timestamp = int(time.time()) if timestamp is None else int(timestamp)
    signature_hex = compute_webhook_signature(
        raw_body=raw_body,
        secret=secret,
        timestamp=effective_timestamp,
    )
    return {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": WEBHOOK_USER_AGENT,
        HEADER_EVENT: event_type,
        HEADER_DELIVERY_ID: str(delivery_id),
        HEADER_TIMESTAMP: str(effective_timestamp),
        HEADER_SIGNATURE: format_signature_header(
            timestamp=effective_timestamp,
            signature_hex=signature_hex,
        ),
    }


def _parse_signature_header(signature_header: str) -> tuple[int, str] | None:
    """Extrait (timestamp, signature_v1) depuis X-SikaID-Signature ou retourne None."""
    if not isinstance(signature_header, str) or not signature_header.strip():
        return None
    parts: dict[str, str] = {}
    for item in signature_header.split(","):
        key, sep, value = item.strip().partition("=")
        if not sep or not key or not value:
            return None
        parts[key] = value
    raw_ts = parts.get("t")
    signature_v1 = parts.get(SIGNATURE_VERSION)
    if not raw_ts or not signature_v1:
        return None
    try:
        return int(raw_ts), signature_v1
    except ValueError:
        return None


def verify_webhook_signature(
    *,
    raw_body: bytes,
    secret: str,
    signature_header: str,
    tolerance_seconds: int = DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
    now_timestamp: int | None = None,
) -> bool:
    """Vérifie la signature HMAC-SHA256 et la fenêtre anti-rejeu en temps constant."""
    parsed = _parse_signature_header(signature_header)
    if parsed is None:
        return False
    timestamp, provided_signature = parsed
    current_ts = int(time.time()) if now_timestamp is None else int(now_timestamp)
    if abs(current_ts - timestamp) > max(0, int(tolerance_seconds)):
        return False
    expected_signature = compute_webhook_signature(
        raw_body=raw_body,
        secret=secret,
        timestamp=timestamp,
    )
    return hmac.compare_digest(provided_signature, expected_signature)
