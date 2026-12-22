"""Tests automatisés exécutant l'exemple Python de vérification de signature documenté."""

import re
import uuid
from pathlib import Path
from typing import Any

from apps.webhooks.services.signing import (
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    build_signed_webhook_headers,
    serialize_webhook_payload,
)

DOCS_WEBHOOKS_PATH = Path(__file__).resolve().parent.parent / "docs" / "phase-6" / "webhooks.md"


def _load_documented_verifier() -> Any:
    """Extrait et exécute l'exemple Python de docs/phase-6/webhooks.md."""
    markdown = DOCS_WEBHOOKS_PATH.read_text(encoding="utf-8")
    match = re.search(
        r"```python\s*\n(.*?def verify_sikaid_webhook.*?)```",
        markdown,
        flags=re.DOTALL,
    )
    assert match is not None, "Bloc Python verify_sikaid_webhook introuvable dans webhooks.md."

    namespace: dict[str, Any] = {}
    exec(match.group(1), namespace)  # noqa: S102 - exécution contrôlée du snippet documenté.
    verifier = namespace.get("verify_sikaid_webhook")
    assert callable(verifier), "La fonction verify_sikaid_webhook doit être définie."
    return verifier


def test_documented_python_snippet_verifies_real_sikaid_headers() -> None:
    """L'exemple Python de la documentation valide un webhook signé par SikaID."""
    verify_sikaid_webhook = _load_documented_verifier()
    secret = "whsec_demo_documented_snippet_only"
    raw_body = serialize_webhook_payload(
        {
            "event_id": str(uuid.uuid4()),
            "event_type": "verification.completed",
            "environment": "sandbox",
            "data": {"status": "completed", "comparison_result": "match"},
        }
    )
    ts = 1_766_426_400
    headers = build_signed_webhook_headers(
        event_type="verification.completed",
        delivery_id=uuid.uuid4(),
        raw_body=raw_body,
        secret=secret,
        timestamp=ts,
    )

    assert verify_sikaid_webhook(
        raw_body,
        secret,
        headers[HEADER_SIGNATURE],
        headers[HEADER_TIMESTAMP],
        now=ts + 120,
    )
    # Limite exacte de 5 minutes (300 s) acceptée ; 301 s rejeté (passé et futur).
    assert verify_sikaid_webhook(
        raw_body,
        secret,
        headers[HEADER_SIGNATURE],
        headers[HEADER_TIMESTAMP],
        now=ts + 300,
    )
    assert not verify_sikaid_webhook(
        raw_body,
        secret,
        headers[HEADER_SIGNATURE],
        headers[HEADER_TIMESTAMP],
        now=ts + 301,
    )
    assert not verify_sikaid_webhook(
        raw_body,
        secret,
        headers[HEADER_SIGNATURE],
        headers[HEADER_TIMESTAMP],
        now=ts - 301,
    )


def test_documented_python_snippet_rejects_tampering_and_malformed_inputs() -> None:
    """L'exemple Python documenté rejette proprement altération, mauvais secret et décalage."""
    verify_sikaid_webhook = _load_documented_verifier()
    secret = "whsec_demo_documented_snippet_only"
    raw_body = b'{"event_type":"verification.failed"}'
    ts = 1_766_426_400
    headers = build_signed_webhook_headers(
        event_type="verification.failed",
        delivery_id=uuid.uuid4(),
        raw_body=raw_body,
        secret=secret,
        timestamp=ts,
    )

    # Corps modifié, mauvais secret ou en-tête X-SikaID-Timestamp incohérent.
    assert not verify_sikaid_webhook(
        raw_body + b" ",
        secret,
        headers[HEADER_SIGNATURE],
        headers[HEADER_TIMESTAMP],
        now=ts,
    )
    assert not verify_sikaid_webhook(
        raw_body,
        "whsec_wrong_secret_only",
        headers[HEADER_SIGNATURE],
        headers[HEADER_TIMESTAMP],
        now=ts,
    )
    assert not verify_sikaid_webhook(
        raw_body,
        secret,
        headers[HEADER_SIGNATURE],
        str(ts + 1),
        now=ts,
    )

    # Entrées mal formées : doivent retourner False sans lever d'exception.
    for bad_sig in ("", "malformed", "t=abc,v1=deadbeef", "t=1766426400", "v1=deadbeef"):
        assert not verify_sikaid_webhook(raw_body, secret, bad_sig, now=ts)
