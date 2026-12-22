"""Tests Phase 4B sur PostgreSQL 16 : rattrapage, purge de rétention et vrai worker Celery."""

import io
import json
import logging
import os
import subprocess
import sys
import time
import uuid
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote, urlsplit, urlunsplit

import pytest
import redis
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import override_settings
from django.utils import timezone
from PIL import Image
from rest_framework.test import APIClient

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services.lifecycle import create_api_key
from apps.api_keys.services.seed import seed_api_key_scopes
from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog
from apps.companies.models import Company, CompanyStatus, Membership, MembershipStatus
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import User
from apps.verifications.engine import EngineProcessingResult, SimulatedDocumentEngine
from apps.verifications.engine.base import TransientProcessingError
from apps.verifications.exceptions import PrivateStorageError
from apps.verifications.models import (
    Verification,
    VerificationDocument,
    VerificationDocumentSide,
    VerificationMode,
    VerificationStatus,
)
from apps.verifications.services.processing import (
    ERROR_MAX_ATTEMPTS_EXCEEDED,
    acquire_verification_for_processing,
    mark_verification_completed,
    run_verification_processing,
)
from apps.verifications.services.recovery import recover_stalled_verifications
from apps.verifications.services.retention import purge_expired_verification_documents
from apps.verifications.services.storage import (
    delete_private_document,
    resolve_private_storage_path,
)
from apps.verifications.services.verifications import submit_verification_with_documents
from apps.verifications.tasks import (
    MAINTENANCE_QUEUE,
    purge_expired_verification_documents_task,
    recover_stalled_verifications_task,
)
from config.celery import app as celery_app

_TEST_PEPPERS = {1: "test-only-phase4b-pepper-0123456789abcdef"}
_REAL_WORKER_REDIS_DB = 15


def _make_png_bytes(color: tuple[int, int, int] = (20, 90, 140)) -> bytes:
    """Génère une image PNG valide minimale respectant les dimensions requises."""
    buf = io.BytesIO()
    Image.new("RGB", (200, 150), color=color).save(buf, format="PNG")
    return buf.getvalue()


def _make_uploaded_png(name: str) -> SimpleUploadedFile:
    """Crée un fichier multipart PNG valide pour les requêtes HTTP."""
    return SimpleUploadedFile(name, _make_png_bytes(), content_type="image/png")


def _noop_guard(_company: Company, _actor: User) -> None:
    """Garde factice post-verrou pour la création de clé API en test."""


def _create_tenant_and_key(
    slug_suffix: str,
    *,
    environment: str = APIKeyEnvironment.SANDBOX,
) -> tuple[Company, uuid.UUID, str]:
    """Crée une entreprise active et une clé API dotée des scopes vérifications."""
    seed_api_key_scopes()
    company = Company.objects.create(
        name=f"Tenant Maint {slug_suffix}",
        slug=f"tenant-maint-{slug_suffix}-{uuid.uuid4().hex[:6]}",
        country_code="TG",
        status=CompanyStatus.ACTIVE,
    )
    roles = create_tenant_system_roles(company)
    owner = User.objects.create_user(
        email=f"ops-{slug_suffix}-{uuid.uuid4().hex[:6]}@sikaid.tg",
        password="Valid-Phase4B-Password!987",
        is_active=True,
        is_email_verified=True,
    )
    Membership.objects.create(
        user=owner,
        company=company,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        created = create_api_key(
            company=company,
            actor=owner,
            name=f"key-{slug_suffix}",
            environment=environment,
            scope_codes=["verifications:create", "verifications:read"],
            post_lock_guard=_noop_guard,
        )
    return company, created.api_key.id, created.raw_key


def _create_submitted_verification(
    tmp_path: Path,
    *,
    company: Company,
    api_key_id: uuid.UUID,
    environment: str = APIKeyEnvironment.SANDBOX,
) -> Verification:
    """Soumet une vérification complète avec recto et verso dans tmp_path."""
    with (
        override_settings(PRIVATE_STORAGE_ROOT=tmp_path),
        patch(
            "apps.verifications.services.processing.enqueue_verification_processing",
            return_value=True,
        ),
    ):
        return submit_verification_with_documents(
            company=company,
            environment=environment,
            api_key_id=api_key_id,
            mode=VerificationMode.EXTRACTION,
            front_file=_make_png_bytes((15, 70, 120)),
            back_file=_make_png_bytes((120, 70, 15)),
        )


def _replace_redis_db(broker_url: str, db_index: int) -> str:
    """Remplace l'index de base Redis d'une URL broker pour isoler le test vrai worker."""
    parts = urlsplit(broker_url)
    return urlunsplit((parts.scheme, parts.netloc, f"/{db_index}", parts.query, parts.fragment))


def _build_active_database_url() -> str:
    """Construit l'URL PostgreSQL pointant exactement sur la base de test active."""
    db_cfg = connection.settings_dict
    user = quote(str(db_cfg["USER"]), safe="")
    password = quote(str(db_cfg["PASSWORD"]), safe="")
    host = db_cfg["HOST"] or "127.0.0.1"
    port = db_cfg["PORT"] or 5432
    name = db_cfg["NAME"]
    return f"postgres://{user}:{password}@{host}:{port}/{name}"


# ---------------------------------------------------------------------------
# 1. Rattrapage périodique (crash simulé, plafond unique, pending, fencing)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_recover_stalled_processing_after_simulated_worker_crash(
    tmp_path: Path,
    django_capture_on_commit_callbacks,
) -> None:
    """Un dossier bloqué en processing après crash est rattrapé et ré-enfilé après COMMIT."""
    company, api_key_id, _ = _create_tenant_and_key("crash-recover")
    stalled = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)
    fresh = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    now = timezone.now()
    stale_started_at = now - timedelta(seconds=600)
    fresh_started_at = now - timedelta(seconds=15)

    # Simule un worker ayant acquis les deux dossiers puis ayant crashé sur stalled.
    assert acquire_verification_for_processing(stalled.id, now=stale_started_at) is not None
    assert acquire_verification_for_processing(fresh.id, now=fresh_started_at) is not None

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            VERIFICATION_STALE_PROCESSING_SECONDS=300,
            VERIFICATION_MAX_PROCESSING_ATTEMPTS=4,
        ),
        patch(
            "apps.verifications.services.recovery.enqueue_verification_processing",
            return_value=True,
        ) as mock_enqueue,
        django_capture_on_commit_callbacks(execute=True),
    ):
        summary = recover_stalled_verifications(now=now)

    assert summary.requeued_processing == 1
    assert summary.failed_processing == 0
    mock_enqueue.assert_called_once_with(stalled.id)

    stalled.refresh_from_db()
    assert stalled.status == VerificationStatus.PENDING
    assert stalled.processing_started_at is None
    assert stalled.completed_at is None
    assert stalled.failed_at is None
    assert stalled.error_code == ""
    # Le compteur de tentatives est conservé (plafond unique).
    assert stalled.processing_attempts == 1

    # Le dossier récent en processing n'est jamais touché.
    fresh.refresh_from_db()
    assert fresh.status == VerificationStatus.PROCESSING
    assert fresh.processing_attempts == 1

    # Un worker suivant traite le dossier rattrapé jusqu'à completed (tentative 2).
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        outcome = run_verification_processing(stalled.id)
    assert outcome.status == "completed"
    stalled.refresh_from_db()
    assert stalled.status == VerificationStatus.COMPLETED
    assert stalled.processing_attempts == 2

    audit_actions = list(
        AuditLog.objects.filter(
            target_id=stalled.id,
            actor_type=AuditActorType.SYSTEM,
            action=AuditAction.VERIFICATION_RECOVERED,
        ).values_list("metadata", flat=True)
    )
    assert len(audit_actions) == 1
    assert audit_actions[0]["reason"] == "stalled_processing"
    assert audit_actions[0]["attempt"] == 1


@pytest.mark.django_db
def test_single_max_attempts_cap_applies_across_celery_retries_and_beat_recoveries(
    tmp_path: Path,
    django_capture_on_commit_callbacks,
) -> None:
    """VERIFICATION_MAX_PROCESSING_ATTEMPTS cumule retries Celery et rattrapages Beat."""
    company, api_key_id, _ = _create_tenant_and_key("unified-cap")
    verification = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    class _TransientOnceEngine(SimulatedDocumentEngine):
        def process_document(
            self,
            front_image: bytes,
            back_image: bytes | None = None,
            document_type: str = "national_id",
            country: str = "TG",
            *,
            front_content_type: str | None = None,
            back_content_type: str | None = None,
        ) -> EngineProcessingResult:
            raise TransientProcessingError("panne temporaire")

    t0 = timezone.now()
    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        VERIFICATION_MAX_PROCESSING_ATTEMPTS=3,
        VERIFICATION_STALE_PROCESSING_SECONDS=300,
    ):
        # Tentative 1 : erreur transitoire -> retry Celery (retour en pending, attempt=1).
        out_1 = run_verification_processing(verification.id, engine=_TransientOnceEngine())
        assert out_1.status == "retry_scheduled"
        verification.refresh_from_db()
        assert verification.status == VerificationStatus.PENDING
        assert verification.processing_attempts == 1

        # Tentative 2 : acquisition puis crash worker simulé -> rattrapage Beat (attempt=2 < 3).
        acq_2 = acquire_verification_for_processing(verification.id, now=t0)
        assert acq_2 is not None and acq_2.attempt == 2
        with (
            patch(
                "apps.verifications.services.recovery.enqueue_verification_processing",
                return_value=True,
            ) as mock_enqueue_2,
            django_capture_on_commit_callbacks(execute=True),
        ):
            rec_2 = recover_stalled_verifications(now=t0 + timedelta(seconds=400))
        assert rec_2.requeued_processing == 1
        assert rec_2.failed_processing == 0
        mock_enqueue_2.assert_called_once_with(verification.id)

        # Tentative 3 : acquisition puis second crash -> plafond 3 atteint -> failed définitif.
        t1 = t0 + timedelta(seconds=450)
        acq_3 = acquire_verification_for_processing(verification.id, now=t1)
        assert acq_3 is not None and acq_3.attempt == 3
        with (
            patch(
                "apps.verifications.services.recovery.enqueue_verification_processing",
                return_value=True,
            ) as mock_enqueue_3,
            django_capture_on_commit_callbacks(execute=True),
        ):
            rec_3 = recover_stalled_verifications(now=t1 + timedelta(seconds=400))
        assert rec_3.requeued_processing == 0
        assert rec_3.failed_processing == 1
        mock_enqueue_3.assert_not_called()

    verification.refresh_from_db()
    assert verification.status == VerificationStatus.FAILED
    assert verification.error_code == ERROR_MAX_ATTEMPTS_EXCEEDED
    assert verification.failed_at is not None
    assert verification.completed_at is None
    assert verification.processing_attempts == 3


@pytest.mark.django_db
def test_recover_stalled_pending_requeues_once_without_storm(
    tmp_path: Path,
    django_capture_on_commit_callbacks,
) -> None:
    """Une vérification restée en pending trop longtemps est ré-enfilée sans tempête."""
    company, api_key_id, _ = _create_tenant_and_key("stale-pending")
    stale_pending = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)
    fresh_pending = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    now = timezone.now()
    old_ts = now - timedelta(seconds=600)
    Verification.objects.filter(pk=stale_pending.id).update(created_at=old_ts, updated_at=old_ts)

    with (
        override_settings(VERIFICATION_STALE_PENDING_SECONDS=300),
        patch(
            "apps.verifications.services.recovery.enqueue_verification_processing",
            return_value=True,
        ) as mock_enqueue,
        django_capture_on_commit_callbacks(execute=True),
    ):
        first = recover_stalled_verifications(now=now)
        # Un second passage immédiat ne doit pas ré-enfiler le même dossier (updated_at rafraîchi).
        second = recover_stalled_verifications(now=now + timedelta(seconds=30))

    assert first.requeued_pending == 1
    assert second.requeued_pending == 0
    mock_enqueue.assert_called_once_with(stale_pending.id)

    fresh_pending.refresh_from_db()
    assert fresh_pending.status == VerificationStatus.PENDING
    assert (
        AuditLog.objects.filter(
            target_id=fresh_pending.id,
            action=AuditAction.VERIFICATION_RECOVERED,
        ).count()
        == 0
    )


@pytest.mark.django_db
def test_recovery_fencing_skips_verification_completed_before_lock(tmp_path: Path) -> None:
    """Si la vérification passe en completed avant le verrou de rattrapage, elle est ignorée."""
    company, api_key_id, _ = _create_tenant_and_key("recover-fencing")
    verification = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)
    started_at = timezone.now() - timedelta(seconds=600)
    acquired = acquire_verification_for_processing(verification.id, now=started_at)
    assert acquired is not None

    # Complète la vérification avant la passe de rattrapage.
    assert mark_verification_completed(verification.id, expected_attempt=acquired.attempt) is True

    with override_settings(VERIFICATION_STALE_PROCESSING_SECONDS=300):
        summary = recover_stalled_verifications()

    assert summary.requeued_processing == 0
    assert summary.failed_processing == 0
    verification.refresh_from_db()
    assert verification.status == VerificationStatus.COMPLETED


# ---------------------------------------------------------------------------
# 2. Purge périodique de rétention (disque avant DB, processing protégé, idempotence)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_retention_purge_deletes_files_and_document_rows_keeps_verification_and_is_idempotent(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Purge fichiers + lignes VerificationDocument, conserve Verification, sans PII, idempotent."""
    company, api_key_id, raw_key = _create_tenant_and_key("retention-ok")
    expired_verif = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)
    active_verif = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        assert run_verification_processing(expired_verif.id).status == "completed"
        assert run_verification_processing(active_verif.id).status == "completed"

    expired_docs = list(expired_verif.documents.all())
    active_docs = list(active_verif.documents.all())
    assert len(expired_docs) == 2
    assert len(active_docs) == 2

    now = timezone.now()
    # Fait expirer uniquement expired_verif (en respectant ck_verif_expires_after_created).
    Verification.objects.filter(pk=expired_verif.id).update(
        created_at=now - timedelta(days=31),
        expires_at=now - timedelta(hours=1),
    )

    with (
        override_settings(PRIVATE_STORAGE_ROOT=tmp_path),
        caplog.at_level(logging.DEBUG),
    ):
        first = purge_expired_verification_documents(now=now)
        second = purge_expired_verification_documents(now=now)

        # Fichiers expirés supprimés du disque, fichiers actifs intacts.
        for doc in expired_docs:
            assert not resolve_private_storage_path(doc.storage_key).exists()
        for doc in active_docs:
            assert resolve_private_storage_path(doc.storage_key).is_file()

    assert first.purged_verifications == 1
    assert first.deleted_documents == 2
    assert first.deleted_files == 2
    assert first.errors == 0
    # Seconde exécution strictement idempotente.
    assert second.purged_verifications == 0
    assert second.deleted_documents == 0
    assert second.deleted_files == 0

    # Lignes VerificationDocument expirées supprimées, mais Verification conservée et horodatée.
    assert VerificationDocument.objects.filter(verification_id=expired_verif.id).count() == 0
    assert VerificationDocument.objects.filter(verification_id=active_verif.id).count() == 2

    expired_verif.refresh_from_db()
    assert expired_verif.status == VerificationStatus.COMPLETED
    assert expired_verif.documents_purged_at == now
    active_verif.refresh_from_db()
    assert active_verif.documents_purged_at is None

    # GET reste lisible avec le statut conservé et 0 document.
    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        resp = APIClient().get(
            f"/api/v1/verifications/{expired_verif.id}",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
        )
    assert resp.status_code == 200
    assert resp.json()["status"] == VerificationStatus.COMPLETED
    assert resp.json()["documents"] == []

    # AuditLog sans PII, sans storage_key et sans sha256 ; aucun doublon après le 2e passage.
    purge_audits = list(
        AuditLog.objects.filter(
            target_id=expired_verif.id,
            action=AuditAction.VERIFICATION_DOCUMENTS_PURGED,
        ).values("action", "actor_type", "metadata")
    )
    assert len(purge_audits) == 1
    assert purge_audits[0]["actor_type"] == AuditActorType.SYSTEM
    assert purge_audits[0]["metadata"]["deleted_documents_count"] == 2
    assert purge_audits[0]["metadata"]["deleted_files_count"] == 2

    audit_blob = json.dumps(purge_audits, default=str)
    for doc in expired_docs:
        assert doc.storage_key not in audit_blob
        assert doc.sha256 not in audit_blob
        assert doc.storage_key not in caplog.text
        assert doc.sha256 not in caplog.text


@pytest.mark.django_db
def test_retention_purge_never_touches_verification_in_processing(tmp_path: Path) -> None:
    """Une vérification expirée en cours de traitement (processing) n'est jamais purgée."""
    company, api_key_id, _ = _create_tenant_and_key("retention-proc")
    verif = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    now = timezone.now()
    assert acquire_verification_for_processing(verif.id, now=now) is not None
    Verification.objects.filter(pk=verif.id).update(
        created_at=now - timedelta(days=31),
        expires_at=now - timedelta(minutes=5),
    )

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        summary = purge_expired_verification_documents(now=now)
        for doc in verif.documents.all():
            assert resolve_private_storage_path(doc.storage_key).is_file()

    assert summary.purged_verifications == 0
    assert summary.deleted_documents == 0
    verif.refresh_from_db()
    assert verif.status == VerificationStatus.PROCESSING
    assert verif.documents_purged_at is None
    assert verif.documents.count() == 2


@pytest.mark.django_db
def test_retention_purge_disk_io_failure_preserves_db_rows_then_recovers_idempotently(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Prouve l'ordre disque avant DB : une erreur d'E/S conserve les lignes DB pour reprise."""
    company, api_key_id, _ = _create_tenant_and_key("retention-io-err")
    verif = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        assert run_verification_processing(verif.id).status == "completed"

    now = timezone.now()
    Verification.objects.filter(pk=verif.id).update(
        created_at=now - timedelta(days=31),
        expires_at=now - timedelta(hours=1),
    )
    back_doc = verif.documents.get(document_side=VerificationDocumentSide.BACK)
    front_doc = verif.documents.get(document_side=VerificationDocumentSide.FRONT)

    def _fail_on_back(storage_key: str) -> bool:
        if storage_key == back_doc.storage_key:
            raise PrivateStorageError("erreur disque simulée", code="STORAGE_IO_ERROR")
        return delete_private_document(storage_key)

    with (
        override_settings(PRIVATE_STORAGE_ROOT=tmp_path),
        patch(
            "apps.verifications.services.retention.delete_private_document",
            side_effect=_fail_on_back,
        ),
        caplog.at_level(logging.ERROR),
    ):
        failed_pass = purge_expired_verification_documents(now=now)

    assert failed_pass.purged_verifications == 0
    assert failed_pass.errors == 1
    # Les deux lignes VerificationDocument restent présentes et documents_purged_at reste NULL.
    verif.refresh_from_db()
    assert verif.documents_purged_at is None
    assert verif.documents.count() == 2
    assert back_doc.storage_key not in caplog.text
    assert front_doc.storage_key not in caplog.text

    # Passe suivante sans panne : front déjà supprimé (idempotent), back supprimé -> succès complet.
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        ok_pass = purge_expired_verification_documents(now=now)
        assert not resolve_private_storage_path(front_doc.storage_key).exists()
        assert not resolve_private_storage_path(back_doc.storage_key).exists()

    assert ok_pass.purged_verifications == 1
    assert ok_pass.deleted_documents == 2
    assert ok_pass.deleted_files == 1
    assert ok_pass.errors == 0
    verif.refresh_from_db()
    assert verif.documents_purged_at == now
    assert verif.documents.count() == 0


@pytest.mark.django_db
def test_beat_maintenance_tasks_metadata_and_smoke_execution() -> None:
    """Vérifie le routage maintenance, ignore_result=True et l'exécution des tâches Beat."""
    assert recover_stalled_verifications_task.queue == MAINTENANCE_QUEUE
    assert recover_stalled_verifications_task.ignore_result is True
    assert purge_expired_verification_documents_task.queue == MAINTENANCE_QUEUE
    assert purge_expired_verification_documents_task.ignore_result is True

    recovery_result = recover_stalled_verifications_task.run()
    purge_result = purge_expired_verification_documents_task.run()
    assert recovery_result["requeued_processing"] == 0
    assert purge_result["purged_verifications"] == 0


# ---------------------------------------------------------------------------
# 3. Test d'intégration avec vrai processus worker Celery sur Redis 7
# ---------------------------------------------------------------------------


@pytest.mark.celery_worker
@pytest.mark.django_db(transaction=True)
def test_real_celery_worker_processes_verification_end_to_end_via_redis(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Flux complet POST -> on_commit -> Redis -> vrai worker Celery (--pool=solo) -> completed."""
    isolated_broker_url = _replace_redis_db(settings.CELERY_BROKER_URL, _REAL_WORKER_REDIS_DB)
    redis_client = redis.Redis.from_url(isolated_broker_url, socket_connect_timeout=3)
    redis_client.ping()
    redis_client.flushdb()

    company, _, raw_key = _create_tenant_and_key("real-worker")
    worker_env = os.environ.copy()
    worker_env.update(
        {
            "DJANGO_SETTINGS_MODULE": "config.settings.test",
            "DATABASE_URL": _build_active_database_url(),
            "CELERY_BROKER_URL": isolated_broker_url,
            "CELERY_TASK_ALWAYS_EAGER": "false",
            "PRIVATE_STORAGE_ROOT": str(tmp_path),
            "API_KEY_PEPPERS": json.dumps({"1": _TEST_PEPPERS[1]}),
            "API_KEY_ACTIVE_PEPPER_VERSION": "1",
        }
    )

    worker_name = f"sikaid-test-worker-{uuid.uuid4().hex[:8]}@localhost"
    worker_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "celery",
            "-A",
            "config",
            "worker",
            "--pool=solo",
            "-Q",
            "verifications",
            "--loglevel=info",
            "--without-gossip",
            "--without-mingle",
            "--without-heartbeat",
            "-n",
            worker_name,
        ],
        env=worker_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    from kombu import pools

    def _reset_celery_pools() -> None:
        pools.reset()
        celery_app._pool = None
        celery_app.amqp._producer_pool = None

    previous_eager = celery_app.conf.task_always_eager
    previous_broker = celery_app.conf.broker_url
    try:
        # Celery 5 lit CELERY_BROKER_URL dans os.environ en priorité : on l'isole sur DB 15.
        monkeypatch.setenv("CELERY_BROKER_URL", isolated_broker_url)
        celery_app.conf.task_always_eager = False
        celery_app.conf.broker_url = isolated_broker_url
        _reset_celery_pools()

        client = APIClient()
        with override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
            CELERY_TASK_ALWAYS_EAGER=False,
            CELERY_BROKER_URL=isolated_broker_url,
        ):
            post_resp = client.post(
                "/api/v1/verifications",
                data={
                    "mode": VerificationMode.EXTRACTION,
                    "front": _make_uploaded_png("front.png"),
                    "back": _make_uploaded_png("back.png"),
                },
                format="multipart",
                HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
            )

        assert post_resp.status_code == 201
        assert post_resp.json()["status"] == VerificationStatus.PENDING
        verification_id = post_resp.json()["id"]

        # Attente strictement bornée (25s max) de la complétion par le processus worker externe.
        deadline = time.monotonic() + 25.0
        final_status = VerificationStatus.PENDING
        while time.monotonic() < deadline:
            if worker_proc.poll() is not None:
                output = worker_proc.stdout.read() if worker_proc.stdout else ""
                pytest.fail(
                    f"Le worker Celery s'est arrêté prématurément (code={worker_proc.returncode}): "
                    f"{output[-1000:]}"
                )
            verif = Verification.objects.get(pk=verification_id)
            final_status = verif.status
            if final_status in (VerificationStatus.COMPLETED, VerificationStatus.FAILED):
                break
            time.sleep(0.2)

        if final_status != VerificationStatus.COMPLETED:
            queue_len = redis_client.llen("verifications")
            worker_proc.terminate()
            try:
                out, _ = worker_proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                worker_proc.kill()
                out, _ = worker_proc.communicate(timeout=5)
            pytest.fail(
                f"Statut final inattendu={final_status} (queue_len={queue_len}). "
                f"Sortie worker: {out[-1500:]}"
            )

        with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
            get_resp = client.get(
                f"/api/v1/verifications/{verification_id}",
                HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
            )
        assert get_resp.status_code == 200
        body = get_resp.json()
        assert body["status"] == VerificationStatus.COMPLETED
        assert body["error_code"] is None
        assert body["processing_started_at"] is not None
        assert body["completed_at"] is not None
        assert body["failed_at"] is None
        assert company.verifications.get(pk=verification_id).processing_attempts == 1
    finally:
        # Restauration systématique de la configuration Celery, arrêt propre du worker et flush.
        celery_app.conf.task_always_eager = previous_eager
        celery_app.conf.broker_url = previous_broker
        _reset_celery_pools()
        if worker_proc.poll() is None:
            worker_proc.terminate()
            try:
                worker_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                worker_proc.kill()
                worker_proc.wait(timeout=5)
        if worker_proc.stdout is not None and not worker_proc.stdout.closed:
            worker_proc.stdout.close()
        redis_client.flushdb()
        redis_client.close()
