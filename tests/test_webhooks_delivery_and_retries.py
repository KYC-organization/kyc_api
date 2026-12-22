"""Tests Phase 6 (Lot 3) : livraison Celery, retries avec jitter, rattrapage Beat et hook."""

import json
import logging
import random
import socket
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import patch

import httpx
import pytest
from django.db import connections
from django.test import override_settings
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import Company, CompanyStatus
from apps.verifications.models import (
    Verification,
    VerificationComparisonResult,
    VerificationMode,
    VerificationStatus,
)
from apps.verifications.services.processing import (
    mark_verification_completed,
    mark_verification_failed,
    register_verification_terminal_hook,
)
from apps.webhooks.models import (
    WebhookDelivery,
    WebhookDeliveryStatus,
    WebhookEndpoint,
    WebhookEventType,
)
from apps.webhooks.services.crypto import (
    encrypt_webhook_secret,
    generate_webhook_signing_secret,
)
from apps.webhooks.services.delivery import enqueue_webhook_delivery, run_webhook_delivery
from apps.webhooks.services.dispatch import (
    build_verification_webhook_payload,
    compute_verification_event_id,
    dispatch_verification_terminal_event,
)
from apps.webhooks.services.recovery import recover_stalled_webhook_deliveries
from apps.webhooks.services.retry_policy import (
    ERROR_ENDPOINT_DISABLED,
    ERROR_MAX_ATTEMPTS_EXCEEDED,
    WEBHOOKS_QUEUE,
    compute_retry_delay_seconds,
)
from apps.webhooks.services.signing import HEADER_SIGNATURE, verify_webhook_signature
from apps.webhooks.tasks import deliver_webhook, recover_stalled_webhook_deliveries_task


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


def _create_company(prefix: str) -> Company:
    """Crée une entreprise opérationnelle de test."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Delivery Co {prefix}-{suffix}",
        slug=f"{prefix}-{suffix}",
        status=CompanyStatus.ACTIVE,
    )


def _create_endpoint(
    company: Company,
    *,
    environment: str = APIKeyEnvironment.SANDBOX,
    events: list[str] | None = None,
    is_active: bool = True,
) -> tuple[WebhookEndpoint, str]:
    """Crée un WebhookEndpoint chiffré et retourne (endpoint, raw_secret)."""
    raw_secret, secret_prefix = generate_webhook_signing_secret()
    encrypted, key_version = encrypt_webhook_secret(raw_secret)
    endpoint = WebhookEndpoint.objects.create(
        company=company,
        environment=environment,
        url="https://hooks.client.example/sikaid",
        subscribed_events=(
            list(events)
            if events is not None
            else [
                WebhookEventType.VERIFICATION_COMPLETED,
                WebhookEventType.VERIFICATION_FAILED,
            ]
        ),
        secret_encrypted=encrypted,
        secret_key_version=key_version,
        secret_prefix=secret_prefix,
        is_active=is_active,
    )
    return endpoint, raw_secret


def _create_verification(
    company: Company,
    *,
    environment: str = APIKeyEnvironment.SANDBOX,
    status: str = VerificationStatus.PROCESSING,
) -> Verification:
    """Crée une vérification synthétique conforme aux contraintes CHECK du modèle."""
    now = timezone.now()
    is_processing = status == VerificationStatus.PROCESSING
    is_completed = status == VerificationStatus.COMPLETED
    is_failed = status == VerificationStatus.FAILED
    return Verification.objects.create(
        company=company,
        environment=environment,
        api_key_id=uuid.uuid4(),
        mode=VerificationMode.VERIFICATION,
        external_reference="ref-synth-001",
        status=status,
        processing_started_at=now if is_processing else None,
        processing_attempts=1 if (is_processing or is_completed or is_failed) else 0,
        completed_at=now if is_completed else None,
        failed_at=now if is_failed else None,
        error_code="engine_error" if is_failed else "",
        created_at=now,
        expires_at=now + timedelta(days=30),
    )


# ---------------------------------------------------------------------------
# 1. Payload strictement sans PII et backoff exponentiel avec jitter
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_webhook_payload_uses_strict_whitelist_and_zero_pii() -> None:
    """Le payload webhook ne contient que la liste blanche et exclut toute donnée personnelle."""
    company = _create_company("pii")
    verification = _create_verification(company, status=VerificationStatus.COMPLETED)
    Verification.objects.filter(pk=verification.id).update(
        completed_at=timezone.now(),
        comparison_result=VerificationComparisonResult.MATCH,
        # Simule une clé inattendue dans field_verdicts pour vérifier le filtrage par liste blanche.
        field_verdicts={
            "last_name": "match",
            "document_number": "mismatch",
            "raw_extracted_cni": "TG-999999999",
        },
        engine_metadata={"is_simulated": True, "engine_name": "simulated"},
    )
    verification.refresh_from_db()

    event_id = compute_verification_event_id(
        verification.id,
        WebhookEventType.VERIFICATION_COMPLETED,
    )
    payload = build_verification_webhook_payload(
        verification,
        event_id=event_id,
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
    )

    assert set(payload.keys()) == {
        "event_id",
        "event_type",
        "api_version",
        "created_at",
        "environment",
        "data",
    }
    assert set(payload["data"].keys()) == {
        "verification_id",
        "external_reference",
        "mode",
        "document_type",
        "country",
        "status",
        "comparison_result",
        "field_verdicts",
        "is_simulated",
        "error_code",
        "completed_at",
        "failed_at",
    }
    assert payload["data"]["field_verdicts"] == {
        "last_name": "match",
        "document_number": "mismatch",
    }
    serialized = json.dumps(payload)
    assert "TG-999999999" not in serialized
    assert "raw_extracted_cni" not in serialized
    assert "declared_data" not in serialized


def test_backoff_delay_is_exponential_bounded_and_uses_jitter() -> None:
    """Le délai de retry suit un backoff exponentiel borné avec jitter non constant."""
    with override_settings(
        WEBHOOK_RETRY_BASE_DELAY_SECONDS=10,
        WEBHOOK_RETRY_MAX_DELAY_SECONDS=60,
    ):
        # Avec jitter ±20 % : attempt=1 -> [8, 12], attempt=2 -> [16, 24], attempt=4 -> [48, 60].
        samples_a1 = [compute_retry_delay_seconds(1, rng=random.Random(seed)) for seed in range(20)]
        samples_a2 = [compute_retry_delay_seconds(2, rng=random.Random(seed)) for seed in range(20)]
        samples_cap = [
            compute_retry_delay_seconds(10, rng=random.Random(seed)) for seed in range(20)
        ]

    assert all(8 <= delay <= 12 for delay in samples_a1)
    assert all(16 <= delay <= 24 for delay in samples_a2)
    assert all(48 <= delay <= 60 for delay in samples_cap)
    # Le jitter produit plusieurs valeurs distinctes (pas un délai rigide).
    assert len(set(samples_a2)) > 1


# ---------------------------------------------------------------------------
# 2. Dispatch idempotent, isolation tenant/env et hook terminal résilient
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_dispatch_is_idempotent_isolated_and_triggered_via_on_commit() -> None:
    """La transition completed isole strictement sandbox/live et reste idempotente."""
    company_a = _create_company("disp-a")
    company_b = _create_company("disp-b")
    ep_a_sandbox, _ = _create_endpoint(
        company_a,
        environment=APIKeyEnvironment.SANDBOX,
        events=[WebhookEventType.VERIFICATION_COMPLETED],
    )
    ep_a_live, _ = _create_endpoint(
        company_a,
        environment=APIKeyEnvironment.LIVE,
        events=[WebhookEventType.VERIFICATION_COMPLETED],
    )
    # Endpoints qui ne doivent PAS recevoir l'événement : autre event, inactif, autre entreprise.
    _create_endpoint(
        company_a,
        environment=APIKeyEnvironment.SANDBOX,
        events=[WebhookEventType.VERIFICATION_FAILED],
    )
    _create_endpoint(company_a, environment=APIKeyEnvironment.SANDBOX, is_active=False)
    _create_endpoint(company_b, environment=APIKeyEnvironment.SANDBOX)
    _create_endpoint(company_b, environment=APIKeyEnvironment.LIVE)

    verif_sandbox = _create_verification(company_a, environment=APIKeyEnvironment.SANDBOX)
    verif_live = _create_verification(company_a, environment=APIKeyEnvironment.LIVE)
    enqueued_ids: list[uuid.UUID] = []

    with patch(
        "apps.webhooks.services.dispatch.enqueue_webhook_delivery",
        side_effect=lambda did: enqueued_ids.append(did) or True,
    ):
        assert (
            mark_verification_completed(
                verif_sandbox.id,
                expected_attempt=1,
                comparison_result=VerificationComparisonResult.MATCH,
                field_verdicts={"last_name": "match"},
                engine_metadata={"is_simulated": True},
            )
            is True
        )
        # Un second appel au dispatch pour la même vérification ne crée aucun doublon.
        verif_sandbox.refresh_from_db()
        assert dispatch_verification_terminal_event(verif_sandbox) == []

        # Sens inverse : un événement live ne touche que l'endpoint live (jamais sandbox).
        assert mark_verification_completed(verif_live.id, expected_attempt=1) is True

    sandbox_deliveries = list(WebhookDelivery.objects.filter(verification_id=verif_sandbox.id))
    assert len(sandbox_deliveries) == 1
    assert sandbox_deliveries[0].endpoint_id == ep_a_sandbox.id
    assert sandbox_deliveries[0].environment == APIKeyEnvironment.SANDBOX
    assert sandbox_deliveries[0].company_id == company_a.id

    live_deliveries = list(WebhookDelivery.objects.filter(verification_id=verif_live.id))
    assert len(live_deliveries) == 1
    assert live_deliveries[0].endpoint_id == ep_a_live.id
    assert live_deliveries[0].environment == APIKeyEnvironment.LIVE
    assert enqueued_ids == [sandbox_deliveries[0].id, live_deliveries[0].id]


@pytest.mark.django_db(transaction=True)
def test_failing_webhook_hook_never_breaks_verification_terminal_transition(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Une panne du hook est journalisée sans fuite et ne casse jamais completed/failed."""
    company = _create_company("resilient")
    verif_ok = _create_verification(company)
    verif_ko = _create_verification(company)
    leaked_url = "https://hooks.client.example/private/path?token=ultra-secret"
    leaked_secret = "whsec_live_do_not_log_me_123456"
    leaked_payload = "TG-CNI-SENSITIVE-999"

    def _broken_hook(_verification: Verification) -> None:
        raise RuntimeError(f"panne {leaked_url} {leaked_secret} {leaked_payload}")

    caplog.set_level(logging.ERROR, logger="apps.verifications.services.processing")
    try:
        register_verification_terminal_hook(_broken_hook)
        assert mark_verification_completed(verif_ok.id, expected_attempt=1) is True
        assert (
            mark_verification_failed(
                verif_ko.id,
                expected_attempt=1,
                error_code="PROCESSING_ENGINE_ERROR",
            )
            is True
        )
    finally:
        # Restaure le hook réel de production pour les tests suivants.
        register_verification_terminal_hook(dispatch_verification_terminal_event)

    verif_ok.refresh_from_db()
    verif_ko.refresh_from_db()
    assert verif_ok.status == VerificationStatus.COMPLETED
    assert verif_ko.status == VerificationStatus.FAILED

    # L'erreur est bien journalisée (jamais avalée), mais sans URL, secret ni payload.
    error_messages = [rec.getMessage() for rec in caplog.records if rec.levelno == logging.ERROR]
    assert len(error_messages) == 2
    joined = "\n".join(error_messages)
    assert "RuntimeError" in joined
    assert str(verif_ok.id) in joined
    assert str(verif_ko.id) in joined
    assert leaked_url not in joined
    assert leaked_secret not in joined
    assert leaked_payload not in joined


def test_enqueue_passes_only_delivery_id_never_secret_payload_or_url() -> None:
    """enqueue_webhook_delivery ne transmet que delivery_id au broker Celery."""
    delivery_id = uuid.uuid4()
    with patch("apps.webhooks.tasks.deliver_webhook.apply_async") as mock_apply:
        assert enqueue_webhook_delivery(delivery_id) is True

    mock_apply.assert_called_once_with(args=[str(delivery_id)], queue=WEBHOOKS_QUEUE)
    call_kwargs = mock_apply.call_args.kwargs
    assert call_kwargs["args"] == [str(delivery_id)]
    assert set(call_kwargs.keys()) == {"args", "queue"}


# ---------------------------------------------------------------------------
# 3. Machine à états de livraison : 2xx, retries 5xx/429/408/timeout, 4xx, plafond
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_delivery_succeeds_with_valid_hmac_and_records_audit() -> None:
    """Une réponse 200 marque la livraison succeeded avec HMAC vérifiable et AuditLog."""
    company = _create_company("ok")
    endpoint, raw_secret = _create_endpoint(company)
    delivery = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED, "data": {}},
        max_attempts=3,
    )
    received_headers: dict[str, str] = {}
    received_body = b""

    def _handler(req: httpx.Request) -> httpx.Response:
        nonlocal received_body
        received_headers.update(dict(req.headers))
        received_body = req.content
        return httpx.Response(200)

    outcome = run_webhook_delivery(
        delivery.id,
        transport=httpx.MockTransport(_handler),
        resolver=_fake_resolver(["93.184.216.34"]),
    )
    assert outcome.status == "succeeded"
    assert outcome.http_status == 200
    assert outcome.attempt == 1

    delivery.refresh_from_db()
    assert delivery.status == WebhookDeliveryStatus.SUCCEEDED
    assert delivery.attempt_count == 1
    assert delivery.last_http_status == 200
    assert delivery.last_error_code == ""
    assert delivery.last_duration_ms is not None
    assert delivery.delivered_at is not None
    assert delivery.next_retry_at is None
    assert (
        verify_webhook_signature(
            raw_body=received_body,
            secret=raw_secret,
            signature_header=received_headers[HEADER_SIGNATURE.lower()],
        )
        is True
    )
    assert AuditLog.objects.filter(
        company_id=company.id,
        action=AuditAction.WEBHOOK_DELIVERY_SUCCEEDED,
        target_id=delivery.id,
    ).exists()

    # Un second appel sur une livraison déjà succeeded est ignoré (idempotence).
    second = run_webhook_delivery(
        delivery.id,
        transport=httpx.MockTransport(_handler),
        resolver=_fake_resolver(["93.184.216.34"]),
    )
    assert second.status == "skipped"


@pytest.mark.django_db
@pytest.mark.parametrize("retry_status", [408, 429, 500, 503])
def test_delivery_retries_on_transient_statuses_and_fails_at_cap(retry_status: int) -> None:
    """Les statuts 408, 429 et 5xx planifient un retry jusqu'au plafond puis basculent failed."""
    company = _create_company(f"rt-{retry_status}")
    endpoint, _ = _create_endpoint(company)
    delivery = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_FAILED,
        payload={"event_type": WebhookEventType.VERIFICATION_FAILED},
        max_attempts=2,
    )
    transport = httpx.MockTransport(lambda req: httpx.Response(retry_status))
    resolver = _fake_resolver(["93.184.216.34"])

    out_1 = run_webhook_delivery(
        delivery.id,
        transport=transport,
        resolver=resolver,
        rng=random.Random(1),
    )
    assert out_1.status == "retry_scheduled"
    assert out_1.retry_countdown is not None and out_1.retry_countdown >= 1
    delivery.refresh_from_db()
    assert delivery.status == WebhookDeliveryStatus.PENDING
    assert delivery.attempt_count == 1
    assert delivery.last_http_status == retry_status
    assert delivery.next_retry_at is not None

    # Un worker déclenché avant next_retry_at doit ignorer la livraison (zéro envoi prématuré).
    early = run_webhook_delivery(
        delivery.id,
        transport=transport,
        resolver=resolver,
        now=delivery.next_retry_at - timedelta(seconds=1),
    )
    assert early.status == "skipped"

    out_2 = run_webhook_delivery(
        delivery.id,
        transport=transport,
        resolver=resolver,
        now=delivery.next_retry_at,
        rng=random.Random(2),
    )
    assert out_2.status == "failed"
    assert out_2.error_code == ERROR_MAX_ATTEMPTS_EXCEEDED
    delivery.refresh_from_db()
    assert delivery.status == WebhookDeliveryStatus.FAILED
    assert delivery.attempt_count == 2
    assert delivery.failed_at is not None
    assert delivery.next_retry_at is None


@pytest.mark.django_db
@pytest.mark.parametrize("fatal_status", [400, 401, 403, 404, 422])
def test_delivery_fails_immediately_on_non_retryable_4xx(fatal_status: int) -> None:
    """Les codes 4xx (hors 408/429) échouent définitivement dès la première tentative."""
    company = _create_company(f"f4-{fatal_status}")
    endpoint, _ = _create_endpoint(company)
    delivery = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED},
        max_attempts=5,
    )
    outcome = run_webhook_delivery(
        delivery.id,
        transport=httpx.MockTransport(lambda req: httpx.Response(fatal_status)),
        resolver=_fake_resolver(["93.184.216.34"]),
    )
    assert outcome.status == "failed"
    assert outcome.error_code == f"HTTP_{fatal_status}"
    delivery.refresh_from_db()
    assert delivery.status == WebhookDeliveryStatus.FAILED
    assert delivery.attempt_count == 1
    assert delivery.next_retry_at is None


@pytest.mark.django_db
def test_delivery_retries_on_timeout_and_fails_if_endpoint_disabled() -> None:
    """Timeout planifie un retry ; un endpoint désactivé/supprimé arrête la livraison."""
    company = _create_company("to-dis")
    endpoint, _ = _create_endpoint(company)
    delivery = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED},
        max_attempts=3,
    )

    def _timeout(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=req)

    out_1 = run_webhook_delivery(
        delivery.id,
        transport=httpx.MockTransport(_timeout),
        resolver=_fake_resolver(["93.184.216.34"]),
        rng=random.Random(3),
    )
    assert out_1.status == "retry_scheduled"
    assert out_1.error_code == "WEBHOOK_TIMEOUT"
    delivery.refresh_from_db()
    assert delivery.next_retry_at is not None

    # Soft-delete de l'endpoint avant la tentative suivante -> échec propre sans appel réseau.
    WebhookEndpoint.objects.filter(pk=endpoint.id).update(
        is_active=False,
        deleted_at=timezone.now(),
    )
    out_2 = run_webhook_delivery(
        delivery.id,
        transport=httpx.MockTransport(lambda req: httpx.Response(200)),
        resolver=_fake_resolver(["93.184.216.34"]),
        now=delivery.next_retry_at,
    )
    assert out_2.status == "skipped"
    delivery.refresh_from_db()
    assert delivery.status == WebhookDeliveryStatus.FAILED
    assert delivery.last_error_code == ERROR_ENDPOINT_DISABLED


@pytest.mark.django_db(transaction=True)
def test_parallel_workers_and_countdown_beat_combination_never_double_send() -> None:
    """Deux workers concurrents et countdown/next_retry_at/Beat n'envoient jamais deux fois."""
    company = _create_company("conc")
    endpoint, _ = _create_endpoint(company)
    resolver = _fake_resolver(["93.184.216.34"])

    # Scénario A : 2 workers en concurrence réelle sur la même livraison PENDING initiale.
    delivery_a = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED},
        max_attempts=3,
    )
    calls_a = 0
    lock_a = threading.Lock()
    barrier_a = threading.Barrier(2)

    def _handler_a(req: httpx.Request) -> httpx.Response:
        nonlocal calls_a
        with lock_a:
            calls_a += 1
        return httpx.Response(200)

    def _worker_a() -> str:
        try:
            barrier_a.wait(timeout=5)
            out = run_webhook_delivery(
                delivery_a.id,
                transport=httpx.MockTransport(_handler_a),
                resolver=resolver,
            )
            return out.status
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results_a = sorted(fut.result() for fut in (pool.submit(_worker_a), pool.submit(_worker_a)))

    assert results_a == ["skipped", "succeeded"]
    assert calls_a == 1

    # Scénario B : tentative 1 -> 503 (next_retry_at futur), puis combinaison Beat + countdown.
    delivery_b = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED},
        max_attempts=3,
    )
    t0 = timezone.now()
    out_b1 = run_webhook_delivery(
        delivery_b.id,
        transport=httpx.MockTransport(lambda req: httpx.Response(503)),
        resolver=resolver,
        now=t0,
        rng=random.Random(7),
    )
    assert out_b1.status == "retry_scheduled"
    delivery_b.refresh_from_db()
    assert delivery_b.next_retry_at is not None

    # Avant next_retry_at : un message Celery en double est ignoré (0 envoi).
    assert (
        run_webhook_delivery(
            delivery_b.id,
            transport=httpx.MockTransport(lambda req: httpx.Response(200)),
            resolver=resolver,
            now=delivery_b.next_retry_at - timedelta(seconds=1),
        ).status
        == "skipped"
    )

    # À l'échéance : Beat ré-enfile pendant que le countdown Celery se réveille aussi.
    due_time = delivery_b.next_retry_at + timedelta(seconds=1)
    with patch("apps.webhooks.services.recovery.enqueue_webhook_delivery", return_value=True):
        summary = recover_stalled_webhook_deliveries(now=due_time)
    assert summary.requeued_pending == 1

    calls_b = 0
    lock_b = threading.Lock()
    barrier_b = threading.Barrier(2)

    def _handler_b(req: httpx.Request) -> httpx.Response:
        nonlocal calls_b
        with lock_b:
            calls_b += 1
        return httpx.Response(200)

    def _worker_b() -> str:
        try:
            barrier_b.wait(timeout=5)
            out = run_webhook_delivery(
                delivery_b.id,
                transport=httpx.MockTransport(_handler_b),
                resolver=resolver,
                now=due_time,
            )
            return out.status
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results_b = sorted(fut.result() for fut in (pool.submit(_worker_b), pool.submit(_worker_b)))

    assert results_b == ["skipped", "succeeded"]
    assert calls_b == 1
    delivery_b.refresh_from_db()
    assert delivery_b.status == WebhookDeliveryStatus.SUCCEEDED
    assert delivery_b.attempt_count == 2


# ---------------------------------------------------------------------------
# 4. Tâches Celery et rattrapage périodique Beat
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_beat_recovery_requeues_stalled_delivering_and_due_pending_and_fails_at_cap() -> None:
    """Beat rattrape delivering bloquées, pending échues et pending orphelines sans on_commit."""
    company = _create_company("beat")
    endpoint, _ = _create_endpoint(company)
    now = timezone.now()
    old = now - timedelta(minutes=15)

    stalled_delivering = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={},
        status=WebhookDeliveryStatus.DELIVERING,
        attempt_count=1,
        max_attempts=4,
        delivering_started_at=old,
    )
    capped_delivering = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={},
        status=WebhookDeliveryStatus.DELIVERING,
        attempt_count=3,
        max_attempts=3,
        delivering_started_at=old,
    )
    due_pending = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={},
        status=WebhookDeliveryStatus.PENDING,
        attempt_count=1,
        max_attempts=4,
        next_retry_at=now - timedelta(seconds=10),
    )
    # Livraison PENDING orpheline (attempt_count=0, crash avant on_commit) + PENDING fraîche.
    orphan_pending = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={},
        status=WebhookDeliveryStatus.PENDING,
        attempt_count=0,
        max_attempts=4,
        next_retry_at=None,
    )
    WebhookDelivery.objects.filter(pk=orphan_pending.id).update(updated_at=old)

    fresh_pending = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={},
        status=WebhookDeliveryStatus.PENDING,
        attempt_count=0,
        max_attempts=4,
        next_retry_at=None,
    )

    requeued: list[uuid.UUID] = []
    with patch(
        "apps.webhooks.services.recovery.enqueue_webhook_delivery",
        side_effect=lambda did: requeued.append(did) or True,
    ):
        summary = recover_stalled_webhook_deliveries(now=now)

    assert summary.requeued_delivering == 1
    assert summary.failed_delivering == 1
    assert summary.requeued_pending == 2
    assert set(requeued) == {stalled_delivering.id, due_pending.id, orphan_pending.id}
    assert fresh_pending.id not in requeued

    stalled_delivering.refresh_from_db()
    capped_delivering.refresh_from_db()
    due_pending.refresh_from_db()
    orphan_pending.refresh_from_db()
    assert stalled_delivering.status == WebhookDeliveryStatus.PENDING
    assert capped_delivering.status == WebhookDeliveryStatus.FAILED
    assert capped_delivering.last_error_code == ERROR_MAX_ATTEMPTS_EXCEEDED
    assert due_pending.next_retry_at is None
    assert orphan_pending.status == WebhookDeliveryStatus.PENDING


@pytest.mark.django_db
def test_celery_task_rejects_invalid_uuid_and_beat_task_returns_counters() -> None:
    """Les tâches Celery gèrent les UUID invalides et retournent les compteurs Beat."""
    assert deliver_webhook("not-a-uuid") == "invalid_id"
    result = recover_stalled_webhook_deliveries_task()
    assert set(result.keys()) == {
        "requeued_delivering",
        "failed_delivering",
        "requeued_pending",
        "failed_pending",
    }
