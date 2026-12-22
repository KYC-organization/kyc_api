"""Client HTTP sortant basé sur httpx avec épinglage IP (Host + SNI) et anti-redirection."""

import time
import uuid
from dataclasses import dataclass

import httpx
from django.conf import settings

from apps.webhooks.exceptions import WebhookError
from apps.webhooks.services.signing import build_signed_webhook_headers
from apps.webhooks.services.ssrf import (
    DNSResolver,
    ValidatedWebhookTarget,
    resolve_and_validate_webhook_target,
)

RETRYABLE_CLIENT_STATUS_CODES = frozenset({408, 429})


@dataclass(frozen=True)
class WebhookHTTPResult:
    """Résultat technique minimal d'une tentative HTTP (aucun corps de réponse conservé)."""

    succeeded: bool
    retryable: bool
    http_status: int | None
    error_code: str
    duration_ms: int


def get_webhook_request_timeout() -> float:
    """Retourne le délai maximal (secondes) autorisé pour une requête webhook sortante."""
    return max(1.0, float(getattr(settings, "WEBHOOK_REQUEST_TIMEOUT_SECONDS", 10.0)))


def classify_http_status(status_code: int) -> tuple[bool, bool, str]:
    """Classe un code HTTP en (succeeded, retryable, error_code) selon la politique webhook."""
    if 200 <= status_code < 300:
        return True, False, ""
    if 300 <= status_code < 400:
        return False, False, "WEBHOOK_REDIRECT_REJECTED"
    if status_code in RETRYABLE_CLIENT_STATUS_CODES or 500 <= status_code <= 599:
        return False, True, f"HTTP_{status_code}"
    return False, False, f"HTTP_{status_code}"


def _build_pinned_request(
    *,
    client: httpx.Client,
    target: ValidatedWebhookTarget,
    headers: dict[str, str],
    raw_body: bytes,
) -> httpx.Request:
    """Construit une requête httpx épinglée sur l'IP validée avec Host et SNI d'origine."""
    request_headers = {**headers, "Host": target.host_header}
    extensions: dict[str, object] = {}
    if target.scheme == "https":
        # Transmet le nom d'hôte d'origine au handshake TLS (SNI + vérification certificat).
        extensions["sni_hostname"] = target.hostname
    return client.build_request(
        "POST",
        target.pinned_url,
        headers=request_headers,
        content=raw_body,
        extensions=extensions,
    )


def send_signed_webhook_request(
    *,
    url: str,
    event_type: str,
    delivery_id: uuid.UUID,
    raw_body: bytes,
    secret: str,
    timestamp: int | None = None,
    timeout_seconds: float | None = None,
    transport: httpx.BaseTransport | None = None,
    resolver: DNSResolver | None = None,
) -> WebhookHTTPResult:
    """Valide la cible anti-SSRF, signe le payload et envoie le POST via httpx."""
    started = time.monotonic()
    try:
        if resolver is None:
            target = resolve_and_validate_webhook_target(url)
        else:
            target = resolve_and_validate_webhook_target(url, resolver=resolver)
    except WebhookError as exc:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return WebhookHTTPResult(
            succeeded=False,
            retryable=False,
            http_status=None,
            error_code=exc.code,
            duration_ms=max(0, elapsed_ms),
        )

    headers = build_signed_webhook_headers(
        event_type=event_type,
        delivery_id=delivery_id,
        raw_body=raw_body,
        secret=secret,
        timestamp=timestamp,
    )
    timeout = get_webhook_request_timeout() if timeout_seconds is None else float(timeout_seconds)

    # trust_env=False empêche le détournement via HTTP_PROXY/HTTPS_PROXY ; redirections bloquées.
    client_kwargs: dict[str, object] = {
        "follow_redirects": False,
        "trust_env": False,
        "timeout": httpx.Timeout(timeout),
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    try:
        with httpx.Client(**client_kwargs) as client:  # type: ignore[arg-type]
            request = _build_pinned_request(
                client=client,
                target=target,
                headers=headers,
                raw_body=raw_body,
            )
            response = client.send(request)
            elapsed_ms = int((time.monotonic() - started) * 1000)
            succeeded, retryable, error_code = classify_http_status(response.status_code)
            return WebhookHTTPResult(
                succeeded=succeeded,
                retryable=retryable,
                http_status=response.status_code,
                error_code=error_code,
                duration_ms=max(0, elapsed_ms),
            )
    except httpx.TimeoutException:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return WebhookHTTPResult(
            succeeded=False,
            retryable=True,
            http_status=None,
            error_code="WEBHOOK_TIMEOUT",
            duration_ms=max(0, elapsed_ms),
        )
    except httpx.HTTPError:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return WebhookHTTPResult(
            succeeded=False,
            retryable=True,
            http_status=None,
            error_code="WEBHOOK_NETWORK_ERROR",
            duration_ms=max(0, elapsed_ms),
        )
