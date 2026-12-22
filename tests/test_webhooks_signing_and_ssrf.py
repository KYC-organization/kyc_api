"""Tests Phase 6 (Lot 2) : signature HMAC, anti-rejeu, anti-SSRF épinglé et client httpx."""

import logging
import socket
import uuid

import httpx
import pytest
from django.test import override_settings

from apps.webhooks.exceptions import WebhookSSRFError, WebhookValidationError
from apps.webhooks.services.http_client import (
    classify_http_status,
    send_signed_webhook_request,
)
from apps.webhooks.services.signing import (
    DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
    HEADER_DELIVERY_ID,
    HEADER_EVENT,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    build_signed_webhook_headers,
    compute_webhook_signature,
    serialize_webhook_payload,
    verify_webhook_signature,
)
from apps.webhooks.services.ssrf import (
    is_public_ip_address,
    resolve_and_validate_webhook_target,
    validate_webhook_url_syntax,
)


def _fake_resolver(ips: list[str]):
    """Construit un résolveur DNS factice retournant les adresses IP demandées."""

    def _resolve(
        host: str,
        port: int,
        *args: object,
        **kwargs: object,
    ) -> list[tuple[object, ...]]:
        results: list[tuple[object, ...]] = []
        for ip in ips:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
            results.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
        return results

    return _resolve


# ---------------------------------------------------------------------------
# 1. Signature HMAC-SHA256 et fenêtre anti-rejeu (5 min)
# ---------------------------------------------------------------------------


def test_webhook_hmac_signature_and_replay_window() -> None:
    """La signature HMAC-SHA256 est déterministe et rejette tout timestamp futur/ancien/invalide."""
    secret = "whsec_test_secret_value_for_hmac_verification"
    payload = {"event_type": "verification.completed", "data": {"status": "completed"}}
    raw_body = serialize_webhook_payload(payload)
    delivery_id = uuid.uuid4()
    ts = 1_750_000_000

    headers = build_signed_webhook_headers(
        event_type="verification.completed",
        delivery_id=delivery_id,
        raw_body=raw_body,
        secret=secret,
        timestamp=ts,
    )
    assert headers[HEADER_EVENT] == "verification.completed"
    assert headers[HEADER_DELIVERY_ID] == str(delivery_id)
    assert headers[HEADER_TIMESTAMP] == str(ts)

    expected_hex = compute_webhook_signature(raw_body=raw_body, secret=secret, timestamp=ts)
    assert headers[HEADER_SIGNATURE] == f"t={ts},v1={expected_hex}"

    # Valide dans la fenêtre de ±5 minutes (300 s).
    assert (
        verify_webhook_signature(
            raw_body=raw_body,
            secret=secret,
            signature_header=headers[HEADER_SIGNATURE],
            tolerance_seconds=DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
            now_timestamp=ts + 300,
        )
        is True
    )
    assert (
        verify_webhook_signature(
            raw_body=raw_body,
            secret=secret,
            signature_header=headers[HEADER_SIGNATURE],
            tolerance_seconds=DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
            now_timestamp=ts - 300,
        )
        is True
    )
    # Timestamp trop ancien (+301 s) et timestamp futur (-301 s) -> rejet anti-rejeu.
    assert (
        verify_webhook_signature(
            raw_body=raw_body,
            secret=secret,
            signature_header=headers[HEADER_SIGNATURE],
            tolerance_seconds=DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
            now_timestamp=ts + 301,
        )
        is False
    )
    assert (
        verify_webhook_signature(
            raw_body=raw_body,
            secret=secret,
            signature_header=headers[HEADER_SIGNATURE],
            tolerance_seconds=DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
            now_timestamp=ts - 301,
        )
        is False
    )
    # Timestamp non numérique et signatures mal formées -> False sans exception inattendue.
    for bad_header in (
        "",
        "malformed",
        "t=not-a-number,v1=deadbeef",
        f"t={ts}",
        "v1=deadbeef",
        f"t={ts},v1=",
        f"t={ts},v2={expected_hex}",
    ):
        assert (
            verify_webhook_signature(
                raw_body=raw_body,
                secret=secret,
                signature_header=bad_header,
                now_timestamp=ts,
            )
            is False
        )
    # Mauvais secret ou payload altéré -> rejet.
    assert (
        verify_webhook_signature(
            raw_body=raw_body,
            secret="whsec_wrong_secret",
            signature_header=headers[HEADER_SIGNATURE],
            now_timestamp=ts,
        )
        is False
    )
    assert (
        verify_webhook_signature(
            raw_body=raw_body + b" ",
            secret=secret,
            signature_header=headers[HEADER_SIGNATURE],
            now_timestamp=ts,
        )
        is False
    )


# ---------------------------------------------------------------------------
# 2. Protection anti-SSRF : port 443, IP obfusquées et épinglage IP
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ip_value", "expected"),
    [
        ("93.184.216.34", True),
        ("2606:2800:220:1:248:1893:25c8:1946", True),
        ("127.0.0.1", False),
        ("10.0.0.1", False),
        ("172.16.0.1", False),
        ("192.168.1.10", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),
        ("224.0.0.1", False),
        ("::", False),
        ("::1", False),
        ("fc00::1", False),
        ("fe80::1", False),
        ("::ffff:127.0.0.1", False),
        ("::ffff:169.254.169.254", False),
    ],
)
def test_is_public_ip_address_classifies_ipv4_and_ipv6(ip_value: str, expected: bool) -> None:
    """Seules les IP publiques routables sont autorisées (privées, 0.0.0.0, ::, ::1 rejetées)."""
    assert is_public_ip_address(ip_value) is expected


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://hooks.example.com/sikaid",
        "ftp://hooks.example.com/sikaid",
        "https://localhost/webhook",
        "https://sub.localhost/webhook",
        "https://service.internal/webhook",
        "https://printer.local/webhook",
        # Ports autres que 443 interdits par défaut.
        "https://hooks.example.com:6379/webhook",
        "https://hooks.example.com:5432/webhook",
        "https://hooks.example.com:22/webhook",
        "https://hooks.example.com:8443/webhook",
        # IPv4 en notation décimale, octale, hexadécimale ou abrégée.
        "https://2130706433/webhook",
        "https://0177.0.0.1/webhook",
        "https://0x7f000001/webhook",
        "https://0x7f.0.0.1/webhook",
        "https://127.1/webhook",
    ],
)
def test_ssrf_rejects_http_non_443_ports_local_hosts_and_obfuscated_ipv4(bad_url: str) -> None:
    """HTTP, ports != 443, hôtes locaux et IPv4 décimales/octales/hex sont bloqués par défaut."""
    with pytest.raises(WebhookSSRFError):
        validate_webhook_url_syntax(bad_url)


@pytest.mark.parametrize(
    "forbidden_literal_url",
    [
        "https://0.0.0.0/webhook",
        "https://[::]/webhook",
        "https://[::1]/webhook",
        "https://127.0.0.1/webhook",
        "https://169.254.169.254/latest/meta-data",
    ],
)
def test_ssrf_rejects_unspecified_loopback_and_metadata_literals(
    forbidden_literal_url: str,
) -> None:
    """Les littéraux 0.0.0.0, ::, ::1, 127.0.0.1 et metadata cloud sont rejetés."""
    with pytest.raises(WebhookSSRFError):
        resolve_and_validate_webhook_target(forbidden_literal_url)


@pytest.mark.parametrize(
    "malformed_url",
    [
        "",
        "https://user:pass@hooks.example.com/webhook",
        "https://hooks.example.com/webhook#frag",
        "https://hooks.example.com/with space",
        "https://hooks.example.com:99999/webhook",
    ],
)
def test_ssrf_rejects_malformed_urls_credentials_and_fragments(malformed_url: str) -> None:
    """Les URL malformées, avec identifiants ou fragment sont rejetées."""
    with pytest.raises(WebhookValidationError):
        validate_webhook_url_syntax(malformed_url)


def test_ssrf_pins_validated_public_ip_and_rejects_mixed_or_private_dns() -> None:
    """La cible est épinglée sur l'IP publique validée (port 443) ; tout DNS mixte est bloqué."""
    target = resolve_and_validate_webhook_target(
        "https://hooks.client.example/v1/kyc?env=live",
        resolver=_fake_resolver(["93.184.216.34"]),
    )
    assert target.resolved_ip == "93.184.216.34"
    assert target.port == 443
    assert target.pinned_url == "https://93.184.216.34:443/v1/kyc?env=live"
    assert target.host_header == "hooks.client.example"
    assert target.hostname == "hooks.client.example"

    # IPv6 publique encadrée par des crochets dans pinned_url.
    ipv6_target = resolve_and_validate_webhook_target(
        "https://hooks.client.example/v1/kyc",
        resolver=_fake_resolver(["2606:2800:220:1:248:1893:25c8:1946"]),
    )
    assert ipv6_target.pinned_url == "https://[2606:2800:220:1:248:1893:25c8:1946]:443/v1/kyc"
    assert ipv6_target.host_header == "hooks.client.example"

    # Hôte résolvant vers une IP publique ET une IP privée -> rejeté intégralement.
    with pytest.raises(WebhookSSRFError):
        resolve_and_validate_webhook_target(
            "https://rebind.attacker.example/hook",
            resolver=_fake_resolver(["93.184.216.34", "169.254.169.254"]),
        )

    # En dev/test uniquement avec WEBHOOK_ALLOW_INSECURE_URLS=True, HTTP + port custom sont permis.
    with override_settings(WEBHOOK_ALLOW_INSECURE_URLS=True):
        dev_target = resolve_and_validate_webhook_target(
            "http://127.0.0.1:9000/local-hook",
            resolver=_fake_resolver(["127.0.0.1"]),
        )
    assert dev_target.pinned_url == "http://127.0.0.1:9000/local-hook"
    assert dev_target.host_header == "127.0.0.1:9000"


# ---------------------------------------------------------------------------
# 3. Client HTTP httpx : épinglage IP, Host + SNI, anti-redirection et zéro fuite logs
# ---------------------------------------------------------------------------


def test_httpx_client_connects_to_pinned_ip_with_host_sni_and_zero_url_or_secret_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """httpx se connecte à l'IP validée avec Host+SNI sans logger l'URL complète ni le secret."""
    captured: dict[str, object] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["host"] = request.headers.get("host")
        captured["sni"] = request.extensions.get("sni_hostname")
        captured["signature"] = request.headers.get(HEADER_SIGNATURE)
        captured["event"] = request.headers.get(HEADER_EVENT)
        captured["body"] = request.content
        return httpx.Response(200, text="secret-client-body-never-stored")

    secret = "whsec_client_transport_test_secret_123456"
    raw_body = serialize_webhook_payload({"event_type": "verification.completed"})
    delivery_id = uuid.uuid4()
    ts = 1_750_000_123

    with caplog.at_level(logging.INFO):
        result = send_signed_webhook_request(
            url="https://hooks.bank.example/private-callback-path?client_token=xyz987",
            event_type="verification.completed",
            delivery_id=delivery_id,
            raw_body=raw_body,
            secret=secret,
            timestamp=ts,
            transport=httpx.MockTransport(_handler),
            resolver=_fake_resolver(["93.184.216.34"]),
        )

    assert result.succeeded is True
    assert result.retryable is False
    assert result.http_status == 200
    assert result.error_code == ""
    assert result.duration_ms >= 0
    assert not hasattr(result, "response_body")

    assert captured["url"] == "https://93.184.216.34/private-callback-path?client_token=xyz987"
    assert captured["host"] == "hooks.bank.example"
    assert captured["sni"] == "hooks.bank.example"
    assert captured["event"] == "verification.completed"
    assert captured["body"] == raw_body
    assert (
        verify_webhook_signature(
            raw_body=raw_body,
            secret=secret,
            signature_header=str(captured["signature"]),
            now_timestamp=ts,
        )
        is True
    )

    # Aucun log ne doit contenir le chemin, la query string ni le secret HMAC.
    combined_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert "private-callback-path" not in combined_logs
    assert "client_token=xyz987" not in combined_logs
    assert secret not in combined_logs


@pytest.mark.parametrize(
    ("status_code", "expected"),
    [
        (200, (True, False, "")),
        (204, (True, False, "")),
        (302, (False, False, "WEBHOOK_REDIRECT_REJECTED")),
        (400, (False, False, "HTTP_400")),
        (404, (False, False, "HTTP_404")),
        (408, (False, True, "HTTP_408")),
        (429, (False, True, "HTTP_429")),
        (500, (False, True, "HTTP_500")),
        (503, (False, True, "HTTP_503")),
    ],
)
def test_classify_http_status_matrix(
    status_code: int,
    expected: tuple[bool, bool, str],
) -> None:
    """Vérifie la classification succès / retryable / échec définitif des codes HTTP."""
    assert classify_http_status(status_code) == expected


def test_httpx_client_handles_redirects_timeouts_network_and_ssrf_blocks() -> None:
    """Redirections et SSRF échouent sans retry ; timeouts et erreurs réseau sont retryables."""
    raw_body = serialize_webhook_payload({"event_type": "verification.failed"})
    delivery_id = uuid.uuid4()
    secret = "whsec_error_paths_secret_1234567890"

    # 302 jamais suivie -> WEBHOOK_REDIRECT_REJECTED non retryable.
    redirect_res = send_signed_webhook_request(
        url="https://hooks.bank.example/redirect",
        event_type="verification.failed",
        delivery_id=delivery_id,
        raw_body=raw_body,
        secret=secret,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"})
        ),
        resolver=_fake_resolver(["93.184.216.34"]),
    )
    assert redirect_res.succeeded is False
    assert redirect_res.retryable is False
    assert redirect_res.http_status == 302
    assert redirect_res.error_code == "WEBHOOK_REDIRECT_REJECTED"

    # Timeout httpx -> WEBHOOK_TIMEOUT retryable.
    def _raise_timeout(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=req)

    timeout_res = send_signed_webhook_request(
        url="https://hooks.bank.example/slow",
        event_type="verification.failed",
        delivery_id=delivery_id,
        raw_body=raw_body,
        secret=secret,
        transport=httpx.MockTransport(_raise_timeout),
        resolver=_fake_resolver(["93.184.216.34"]),
    )
    assert timeout_res.succeeded is False
    assert timeout_res.retryable is True
    assert timeout_res.http_status is None
    assert timeout_res.error_code == "WEBHOOK_TIMEOUT"

    # Erreur réseau httpx -> WEBHOOK_NETWORK_ERROR retryable.
    def _raise_connect(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=req)

    net_res = send_signed_webhook_request(
        url="https://hooks.bank.example/down",
        event_type="verification.failed",
        delivery_id=delivery_id,
        raw_body=raw_body,
        secret=secret,
        transport=httpx.MockTransport(_raise_connect),
        resolver=_fake_resolver(["93.184.216.34"]),
    )
    assert net_res.succeeded is False
    assert net_res.retryable is True
    assert net_res.http_status is None
    assert net_res.error_code == "WEBHOOK_NETWORK_ERROR"

    # Blocage SSRF au moment de la livraison (ex. DNS rebinding) -> non retryable, aucun appel HTTP.
    transport_called = False

    def _must_not_be_called(req: httpx.Request) -> httpx.Response:
        nonlocal transport_called
        transport_called = True
        return httpx.Response(200)

    ssrf_res = send_signed_webhook_request(
        url="https://rebind.bank.example/hook",
        event_type="verification.failed",
        delivery_id=delivery_id,
        raw_body=raw_body,
        secret=secret,
        transport=httpx.MockTransport(_must_not_be_called),
        resolver=_fake_resolver(["10.0.0.5"]),
    )
    assert transport_called is False
    assert ssrf_res.succeeded is False
    assert ssrf_res.retryable is False
    assert ssrf_res.error_code == "WEBHOOK_URL_FORBIDDEN"
