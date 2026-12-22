"""Tests PostgreSQL 16 de la Phase 4A : machine à états, moteur simulé, concurrence et retries."""

import io
import json
import logging
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest
from billiard.exceptions import SoftTimeLimitExceeded
from celery.exceptions import Retry
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import IntegrityError, close_old_connections, transaction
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
from apps.verifications.engine import (
    EngineConfigurationError,
    EngineProcessingResult,
    PermanentProcessingError,
    SimulatedDocumentEngine,
    TransientProcessingError,
    get_document_processing_engine,
)
from apps.verifications.models import (
    Verification,
    VerificationDocument,
    VerificationDocumentSide,
    VerificationMode,
    VerificationStatus,
)
from apps.verifications.services.processing import (
    ERROR_DOCUMENT_FILE_MISSING,
    ERROR_MAX_ATTEMPTS_EXCEEDED,
    ERROR_MISSING_REQUIRED_DOCUMENTS,
    ERROR_PROCESSING_ENGINE_ERROR,
    ERROR_PROCESSING_TIMEOUT,
    VERIFICATIONS_QUEUE,
    acquire_verification_for_processing,
    compute_retry_countdown,
    mark_verification_completed,
    mark_verification_failed,
    release_verification_for_retry,
    run_verification_processing,
)
from apps.verifications.services.storage import resolve_private_storage_path
from apps.verifications.services.verifications import (
    create_verification,
    store_verification_document,
    submit_verification_with_documents,
)
from apps.verifications.tasks import process_verification

_TEST_PEPPERS = {1: "phase4-test-pepper-v1-secret-value-at-least-32-chars"}


def _noop_guard(_company: Company, _actor: User) -> None:
    """Garde factice pour create_api_key dans les tests."""


def _make_png_bytes(width: int = 240, height: int = 160) -> bytes:
    """Génère une image PNG synthétique valide en mémoire."""
    buffer = io.BytesIO()
    Image.new("RGB", (width, height), color=(25, 110, 175)).save(buffer, format="PNG")
    return buffer.getvalue()


def _make_uploaded_png(name: str) -> SimpleUploadedFile:
    """Construit un fichier PNG prêt pour POST multipart."""
    return SimpleUploadedFile(name, _make_png_bytes(), content_type="image/png")


def _create_tenant_and_key(
    slug_prefix: str,
    *,
    environment: str = APIKeyEnvironment.SANDBOX,
) -> tuple[Company, uuid.UUID, str]:
    """Crée une entreprise active et une clé API dotée des scopes verifications."""
    seed_api_key_scopes()
    company = Company.objects.create(
        name=f"Corp {slug_prefix}",
        slug=f"{slug_prefix}-{uuid.uuid4().hex[:8]}",
        country_code="TG",
        status=CompanyStatus.ACTIVE,
    )
    roles = create_tenant_system_roles(company)
    owner = User.objects.create_user(
        email=f"owner-{slug_prefix}-{uuid.uuid4().hex[:6]}@sikaid.tg",
        password="StrongPassword!2026",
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
            name=f"key-{slug_prefix}",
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
    """Crée une vérification complète (recto + verso) dans le stockage privé temporaire."""
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        return submit_verification_with_documents(
            company=company,
            environment=environment,
            api_key_id=api_key_id,
            mode=VerificationMode.EXTRACTION,
            front_file=_make_png_bytes(),
            back_file=_make_png_bytes(),
        )


# ---------------------------------------------------------------------------
# 1. Déclenchement via transaction.on_commit (jamais avant COMMIT, UUID seul)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_on_commit_enqueues_uuid_only_and_skips_on_rollback(
    tmp_path: Path,
    django_capture_on_commit_callbacks,
) -> None:
    """La tâche Celery est publiée uniquement après COMMIT avec l'UUID seul, jamais en rollback."""
    company, api_key_id, _ = _create_tenant_and_key("oncommit")

    # Cas 1 : rollback d'une transaction englobante -> aucun callback exécuté.
    with patch("apps.verifications.tasks.process_verification.apply_async") as mock_apply:
        try:
            with django_capture_on_commit_callbacks(execute=True):
                with transaction.atomic():
                    _create_submitted_verification(
                        tmp_path,
                        company=company,
                        api_key_id=api_key_id,
                    )
                    raise RuntimeError("rollback-simule")
        except RuntimeError:
            pass
        mock_apply.assert_not_called()

    # Cas 2 : commit valide -> publication sur la file verifications avec l'UUID seul.
    with patch("apps.verifications.tasks.process_verification.apply_async") as mock_apply:
        with django_capture_on_commit_callbacks(execute=True) as callbacks:
            verification = _create_submitted_verification(
                tmp_path,
                company=company,
                api_key_id=api_key_id,
            )
        assert len(callbacks) == 1
        mock_apply.assert_called_once_with(
            args=[str(verification.id)],
            queue=VERIFICATIONS_QUEUE,
        )


@pytest.mark.django_db
def test_post_verifications_stays_pending_when_broker_enqueue_fails(
    tmp_path: Path,
    django_capture_on_commit_callbacks,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Une panne broker au on_commit n'annule pas le 201 ; le dossier reste en pending."""
    company, _, raw_key = _create_tenant_and_key("broker-down")
    client = APIClient()

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
        ),
        patch(
            "apps.verifications.tasks.process_verification.apply_async",
            side_effect=ConnectionError("redis down"),
        ),
        caplog.at_level(logging.ERROR),
        django_capture_on_commit_callbacks(execute=True),
    ):
        resp = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "external_reference": "SECRET-REF-NO-LOG",
                "front": _make_uploaded_png("front.png"),
                "back": _make_uploaded_png("back.png"),
            },
            format="multipart",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
        )

    assert resp.status_code == 201
    assert resp.json()["status"] == VerificationStatus.PENDING
    assert company.verifications.filter(status=VerificationStatus.PENDING).count() == 1
    assert "SECRET-REF-NO-LOG" not in caplog.text


# ---------------------------------------------------------------------------
# 2. Cycle nominal, contrat moteur simulé et preuve zéro persistance/log/cache
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_nominal_processing_updates_status_audit_and_exposes_safe_get_fields(
    tmp_path: Path,
    django_capture_on_commit_callbacks,
) -> None:
    """POST -> on_commit -> process_verification passe en completed avec AuditLog et GET sûr."""
    company, _, raw_key = _create_tenant_and_key("nominal")
    client = APIClient()

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
        ),
        django_capture_on_commit_callbacks(execute=True),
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
    # La réponse HTTP 201 reflète l'état créé en pending avant le callback on_commit.
    assert post_resp.json()["status"] == VerificationStatus.PENDING
    verification_id = post_resp.json()["id"]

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
    for forbidden_key in ("extracted_data", "quality", "fields", "comparison", "results"):
        assert forbidden_key not in body

    actions = list(
        AuditLog.objects.filter(
            target_id=uuid.UUID(verification_id),
            actor_type=AuditActorType.SYSTEM,
        )
        .order_by("created_at")
        .values_list("action", flat=True)
    )
    assert actions == [
        AuditAction.VERIFICATION_PROCESSING_STARTED,
        AuditAction.VERIFICATION_COMPLETED,
    ]
    assert company.verifications.get(pk=verification_id).processing_attempts == 1


@pytest.mark.django_db
def test_simulated_engine_result_is_never_persisted_logged_or_cached(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Prouve que le résultat du moteur simulé n'est ni en base, ni loggé, ni dans le cache."""
    company, api_key_id, raw_key = _create_tenant_and_key("no-leak-engine")
    verification = _create_submitted_verification(
        tmp_path,
        company=company,
        api_key_id=api_key_id,
    )
    sentinel_value = "SYNTHETIC_EXTRACTED_CNI_MARKER_998877"

    class _SentinelSimulatedEngine(SimulatedDocumentEngine):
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
            super().process_document(front_image, back_image, document_type, country)
            return EngineProcessingResult(
                extracted_data={"document_number": sentinel_value, "full_name": "Kofi Mensah"},
                quality={"simulated": True, "marker": sentinel_value},
                errors=[],
                engine_name=self.engine_name,
                is_simulated=True,
            )

    # La tâche Celery doit ignorer tout stockage dans le result backend Redis.
    assert process_verification.ignore_result is True
    assert SimulatedDocumentEngine().is_simulated is True

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
        ),
        patch.object(cache, "set", wraps=cache.set) as spy_cache_set,
        patch.object(cache, "add", wraps=cache.add) as spy_cache_add,
        caplog.at_level(logging.DEBUG),
    ):
        outcome = run_verification_processing(
            verification.id,
            engine=_SentinelSimulatedEngine(),
        )
        assert outcome.status == "completed"
        spy_cache_set.assert_not_called()
        spy_cache_add.assert_not_called()

        get_resp = APIClient().get(
            f"/api/v1/verifications/{verification.id}",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
        )

    assert get_resp.status_code == 200
    assert sentinel_value not in get_resp.content.decode("utf-8")
    assert sentinel_value not in caplog.text

    db_verif_blob = json.dumps(
        list(Verification.objects.filter(pk=verification.id).values()),
        default=str,
    )
    db_docs_blob = json.dumps(
        list(VerificationDocument.objects.filter(verification_id=verification.id).values()),
        default=str,
    )
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "metadata")), default=str)
    assert sentinel_value not in db_verif_blob
    assert sentinel_value not in db_docs_blob
    assert sentinel_value not in audit_blob


def test_engine_registry_selects_simulated_and_rejects_unknown() -> None:
    """get_document_processing_engine renvoie SimulatedDocumentEngine et rejette un nom inconnu."""
    with override_settings(VERIFICATION_ENGINE="simulated"):
        engine = get_document_processing_engine()
        assert isinstance(engine, SimulatedDocumentEngine)
        assert engine.is_simulated is True

    with override_settings(VERIFICATION_ENGINE="unknown_ocr"):
        with pytest.raises(EngineConfigurationError):
            get_document_processing_engine()


# ---------------------------------------------------------------------------
# 3. Concurrence réelle PostgreSQL (2 workers) et idempotence au rejeu
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_concurrent_workers_process_verification_at_most_once(tmp_path: Path) -> None:
    """Deux threads concurrents sur PostgreSQL ne traitent la vérification qu'une seule fois."""
    company, api_key_id, _ = _create_tenant_and_key("concurrency")
    # En transaction=True, le COMMIT est immédiat : on désactive le callback on_commit
    # pendant la préparation afin que la vérification reste en pending avant la course.
    with patch(
        "apps.verifications.services.processing.enqueue_verification_processing",
        return_value=True,
    ):
        verification = _create_submitted_verification(
            tmp_path,
            company=company,
            api_key_id=api_key_id,
        )
    assert verification.status == VerificationStatus.PENDING

    call_count = 0
    call_lock = threading.Lock()
    barrier = threading.Barrier(2)
    outcomes: list[str] = []

    class _SlowCountingEngine(SimulatedDocumentEngine):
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
            nonlocal call_count
            with call_lock:
                call_count += 1
            time.sleep(0.15)
            return super().process_document(front_image, back_image, document_type, country)

    def _worker() -> None:
        close_old_connections()
        try:
            barrier.wait(timeout=5)
            res = run_verification_processing(
                verification.id,
                engine=_SlowCountingEngine(),
            )
            with call_lock:
                outcomes.append(res.status)
        finally:
            close_old_connections()

    # override_settings modifie un état global non thread-safe : l'appliquer hors des threads.
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

    assert sorted(outcomes) == ["completed", "skipped"]
    assert call_count == 1
    verification.refresh_from_db()
    assert verification.status == VerificationStatus.COMPLETED
    assert verification.processing_attempts == 1


@pytest.mark.django_db
def test_replaying_completed_or_failed_verification_is_strictly_idempotent(tmp_path: Path) -> None:
    """Rejouer process_verification sur un dossier completed ou failed est un no-op."""
    company, api_key_id, _ = _create_tenant_and_key("idempotent")
    verification = _create_submitted_verification(
        tmp_path,
        company=company,
        api_key_id=api_key_id,
    )
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        first = run_verification_processing(verification.id)
    assert first.status == "completed"
    audit_count_after_first = AuditLog.objects.filter(target_id=verification.id).count()

    with (
        override_settings(PRIVATE_STORAGE_ROOT=tmp_path),
        patch(
            "apps.verifications.services.processing.get_document_processing_engine"
        ) as mock_engine,
    ):
        replay = process_verification.run(str(verification.id))
    assert replay == "skipped"
    mock_engine.assert_not_called()
    assert AuditLog.objects.filter(target_id=verification.id).count() == audit_count_after_first

    # Idem pour une vérification déjà en échec (failed).
    failed_verif = create_verification(
        company=company,
        environment=APIKeyEnvironment.SANDBOX,
        api_key_id=api_key_id,
        mode=VerificationMode.EXTRACTION,
    )
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        assert run_verification_processing(failed_verif.id).status == "failed"
        assert run_verification_processing(failed_verif.id).status == "skipped"


# ---------------------------------------------------------------------------
# 4. Précondition recto + verso et absence de fichier sur disque
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_missing_front_or_back_document_marks_verification_failed_without_engine_call(
    tmp_path: Path,
) -> None:
    """L'absence de recto ou verso passe la vérification en failed sans appeler le moteur."""
    company, api_key_id, raw_key = _create_tenant_and_key("precond")

    # Dossier avec uniquement le recto en base (pas de verso).
    verif_no_back = create_verification(
        company=company,
        environment=APIKeyEnvironment.SANDBOX,
        api_key_id=api_key_id,
        mode=VerificationMode.EXTRACTION,
    )
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        store_verification_document(
            company=company,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=api_key_id,
            verification_id=verif_no_back.id,
            document_side=VerificationDocumentSide.FRONT,
            file_data=_make_png_bytes(),
        )
        with patch(
            "apps.verifications.services.processing.get_document_processing_engine"
        ) as mock_engine:
            outcome = run_verification_processing(verif_no_back.id)
        mock_engine.assert_not_called()

    assert outcome.status == "failed"
    assert outcome.error_code == ERROR_MISSING_REQUIRED_DOCUMENTS
    verif_no_back.refresh_from_db()
    assert verif_no_back.status == VerificationStatus.FAILED
    assert verif_no_back.error_code == ERROR_MISSING_REQUIRED_DOCUMENTS
    assert verif_no_back.failed_at is not None

    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        get_resp = APIClient().get(
            f"/api/v1/verifications/{verif_no_back.id}",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
        )
    assert get_resp.status_code == 200
    assert get_resp.json()["status"] == VerificationStatus.FAILED
    assert get_resp.json()["error_code"] == ERROR_MISSING_REQUIRED_DOCUMENTS
    assert get_resp.json()["failed_at"] is not None

    # Dossier avec uniquement le verso en base (pas de recto).
    verif_no_front = create_verification(
        company=company,
        environment=APIKeyEnvironment.SANDBOX,
        api_key_id=api_key_id,
        mode=VerificationMode.EXTRACTION,
    )
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        store_verification_document(
            company=company,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=api_key_id,
            verification_id=verif_no_front.id,
            document_side=VerificationDocumentSide.BACK,
            file_data=_make_png_bytes(),
        )
        outcome_front = run_verification_processing(verif_no_front.id)
    assert outcome_front.status == "failed"
    assert outcome_front.error_code == ERROR_MISSING_REQUIRED_DOCUMENTS


@pytest.mark.django_db
def test_missing_file_on_disk_fails_cleanly_without_leaking_storage_path(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Un fichier absent du stockage privé entraîne failed DOCUMENT_FILE_MISSING sans fuite."""
    company, api_key_id, raw_key = _create_tenant_and_key("missing-file")
    verification = _create_submitted_verification(
        tmp_path,
        company=company,
        api_key_id=api_key_id,
    )
    back_doc = verification.documents.get(document_side=VerificationDocumentSide.BACK)
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        resolve_private_storage_path(back_doc.storage_key).unlink()
        with caplog.at_level(logging.DEBUG):
            outcome = run_verification_processing(verification.id)

    assert outcome.status == "failed"
    assert outcome.error_code == ERROR_DOCUMENT_FILE_MISSING
    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        resp = APIClient().get(
            f"/api/v1/verifications/{verification.id}",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
        )
    assert resp.status_code == 200
    assert resp.json()["error_code"] == ERROR_DOCUMENT_FILE_MISSING
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "metadata")), default=str)
    assert back_doc.storage_key not in resp.content.decode("utf-8")
    assert back_doc.storage_key not in audit_blob
    assert back_doc.storage_key not in caplog.text


# ---------------------------------------------------------------------------
# 5. Retries bornés, SoftTimeLimitExceeded, plafond unique et fencing
# ---------------------------------------------------------------------------


def test_compute_retry_countdown_is_exponential_and_bounded() -> None:
    """Le délai de reprise croît exponentiellement et reste strictement plafonné."""
    with override_settings(
        VERIFICATION_RETRY_BASE_DELAY_SECONDS=10,
        VERIFICATION_RETRY_MAX_DELAY_SECONDS=45,
    ):
        assert compute_retry_countdown(1) == 10
        assert compute_retry_countdown(2) == 20
        assert compute_retry_countdown(3) == 40
        assert compute_retry_countdown(4) == 45
        assert compute_retry_countdown(10) == 45


def _execute_task_following_retries(
    verification: Verification,
    *,
    max_steps: int = 10,
) -> tuple[str, list[int]]:
    """Exécute process_verification en mode eager en suivant chaque celery.exceptions.Retry."""
    countdowns: list[int] = []
    for _ in range(max_steps):
        try:
            result = process_verification.apply(args=[str(verification.id)]).get()
            return str(result), countdowns
        except Retry as retry_exc:
            # Vérifie que la transition processing -> pending est bien committée avant le retry.
            verification.refresh_from_db()
            assert verification.status == VerificationStatus.PENDING
            assert isinstance(retry_exc.when, int)
            countdowns.append(retry_exc.when)
    raise AssertionError("La tâche Celery n'a pas atteint d'état final dans la limite d'étapes.")


@pytest.mark.django_db
def test_transient_error_retries_and_respects_single_max_attempts_cap(tmp_path: Path) -> None:
    """Une erreur transitoire relâche vers pending puis échoue au plafond unique."""
    company, api_key_id, _ = _create_tenant_and_key("retries")

    # Cas 1 : erreur transitoire à la tentative 1, puis succès à la tentative 2 via tâche Celery.
    verif_ok = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)
    attempts_seen = {"count": 0}

    class _FlakyOnceEngine(SimulatedDocumentEngine):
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
            attempts_seen["count"] += 1
            if attempts_seen["count"] == 1:
                raise TransientProcessingError("surcharge temporaire")
            return super().process_document(front_image, back_image, document_type, country)

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            VERIFICATION_MAX_PROCESSING_ATTEMPTS=3,
            VERIFICATION_RETRY_BASE_DELAY_SECONDS=1,
            VERIFICATION_RETRY_MAX_DELAY_SECONDS=5,
        ),
        patch(
            "apps.verifications.services.processing.get_document_processing_engine",
            return_value=_FlakyOnceEngine(),
        ),
    ):
        result, ok_countdowns = _execute_task_following_retries(verif_ok)

    assert result == "completed"
    assert ok_countdowns == [1]
    verif_ok.refresh_from_db()
    assert verif_ok.status == VerificationStatus.COMPLETED
    assert verif_ok.processing_attempts == 2

    # Cas 2 : échec transitoire permanent -> s'arrête exactement au plafond unique (3).
    verif_cap = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)
    always_fail_calls = {"count": 0}

    class _AlwaysTransientEngine(SimulatedDocumentEngine):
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
            always_fail_calls["count"] += 1
            raise TransientProcessingError("indisponible")

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            VERIFICATION_MAX_PROCESSING_ATTEMPTS=3,
            VERIFICATION_RETRY_BASE_DELAY_SECONDS=1,
            VERIFICATION_RETRY_MAX_DELAY_SECONDS=5,
        ),
        patch(
            "apps.verifications.services.processing.get_document_processing_engine",
            return_value=_AlwaysTransientEngine(),
        ),
    ):
        cap_result, cap_countdowns = _execute_task_following_retries(verif_cap)

    assert cap_result == "failed"
    assert cap_countdowns == [1, 2]
    assert always_fail_calls["count"] == 3
    verif_cap.refresh_from_db()
    assert verif_cap.status == VerificationStatus.FAILED
    assert verif_cap.error_code == ERROR_MAX_ATTEMPTS_EXCEEDED
    assert verif_cap.processing_attempts == 3


@pytest.mark.django_db
def test_soft_time_limit_exceeded_ends_in_processing_timeout(tmp_path: Path) -> None:
    """SoftTimeLimitExceeded consommé jusqu'au plafond bascule en failed PROCESSING_TIMEOUT."""
    company, api_key_id, _ = _create_tenant_and_key("timeout")
    verification = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    class _TimeoutEngine(SimulatedDocumentEngine):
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
            raise SoftTimeLimitExceeded()

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        VERIFICATION_MAX_PROCESSING_ATTEMPTS=2,
    ):
        first = run_verification_processing(verification.id, engine=_TimeoutEngine())
        assert first.status == "retry_scheduled"
        assert first.error_code == ERROR_PROCESSING_TIMEOUT

        second = run_verification_processing(verification.id, engine=_TimeoutEngine())
        assert second.status == "failed"
        assert second.error_code == ERROR_PROCESSING_TIMEOUT

    verification.refresh_from_db()
    assert verification.status == VerificationStatus.FAILED
    assert verification.error_code == ERROR_PROCESSING_TIMEOUT
    assert verification.processing_attempts == 2


@pytest.mark.django_db
def test_fencing_by_processing_attempts_blocks_stale_transitions(tmp_path: Path) -> None:
    """Un worker périmé (attempt obsolète) ne peut ni relâcher, ni compléter, ni faire échouer."""
    company, api_key_id, _ = _create_tenant_and_key("fencing")
    verification = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    acquired_1 = acquire_verification_for_processing(verification.id)
    assert acquired_1 is not None and acquired_1.attempt == 1

    # Simule une reprise légitime qui a fait passer la vérification à la tentative 2.
    assert release_verification_for_retry(
        verification.id,
        expected_attempt=1,
        error_code=ERROR_PROCESSING_ENGINE_ERROR,
    )
    acquired_2 = acquire_verification_for_processing(verification.id)
    assert acquired_2 is not None and acquired_2.attempt == 2

    # Le worker zombie de la tentative 1 est bloqué sur TOUTES les transitions.
    assert (
        release_verification_for_retry(
            verification.id,
            expected_attempt=1,
            error_code=ERROR_PROCESSING_ENGINE_ERROR,
        )
        is False
    )
    assert mark_verification_completed(verification.id, expected_attempt=1) is False
    assert (
        mark_verification_failed(
            verification.id,
            expected_attempt=1,
            error_code=ERROR_PROCESSING_ENGINE_ERROR,
        )
        is False
    )

    verification.refresh_from_db()
    assert verification.status == VerificationStatus.PROCESSING
    assert verification.processing_attempts == 2

    # Le worker actif (tentative 2) peut finaliser normalement.
    assert mark_verification_completed(verification.id, expected_attempt=2) is True
    verification.refresh_from_db()
    assert verification.status == VerificationStatus.COMPLETED


# ---------------------------------------------------------------------------
# 6. Isolation multi-tenant et contraintes DB de machine à états
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_tenant_isolation_preserved_after_processing_and_db_state_constraints(
    tmp_path: Path,
) -> None:
    """Isolation 404 uniforme cross-company/cross-env après traitement et CheckConstraint DB."""
    company_a, api_key_a_sb, raw_key_a_sb = _create_tenant_and_key(
        "iso-a",
        environment=APIKeyEnvironment.SANDBOX,
    )
    _, _, raw_key_a_live = _create_tenant_and_key("iso-a-live", environment=APIKeyEnvironment.LIVE)
    _, _, raw_key_b_sb = _create_tenant_and_key("iso-b", environment=APIKeyEnvironment.SANDBOX)

    verification = _create_submitted_verification(
        tmp_path,
        company=company_a,
        api_key_id=api_key_a_sb,
        environment=APIKeyEnvironment.SANDBOX,
    )
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        assert run_verification_processing(verification.id).status == "completed"

    client = APIClient()
    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        ok_resp = client.get(
            f"/api/v1/verifications/{verification.id}",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key_a_sb}",
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["status"] == VerificationStatus.COMPLETED

        for foreign_key in (raw_key_a_live, raw_key_b_sb):
            denied = client.get(
                f"/api/v1/verifications/{verification.id}",
                HTTP_AUTHORIZATION=f"Api-Key {foreign_key}",
            )
            assert denied.status_code == 404
            assert denied.json()["code"] == "VERIFICATION_NOT_FOUND"

    # Contrainte PostgreSQL : un statut FAILED sans error_code est interdit en base.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Verification.objects.filter(pk=verification.id).update(
                status=VerificationStatus.FAILED,
                failed_at=timezone.now(),
                completed_at=None,
                error_code="",
            )

    # Contrainte PostgreSQL : un statut COMPLETED sans completed_at est interdit en base.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Verification.objects.filter(pk=verification.id).update(
                status=VerificationStatus.COMPLETED,
                completed_at=None,
            )


@pytest.mark.django_db
def test_permanent_engine_error_does_not_retry(tmp_path: Path) -> None:
    """Une PermanentProcessingError passe directement en failed sans retry."""
    company, api_key_id, _ = _create_tenant_and_key("perm-err")
    verification = _create_submitted_verification(tmp_path, company=company, api_key_id=api_key_id)

    class _PermanentErrorEngine(SimulatedDocumentEngine):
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
            raise PermanentProcessingError("format non supporté", code="UNSUPPORTED_DOCUMENT")

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        outcome = run_verification_processing(verification.id, engine=_PermanentErrorEngine())

    assert outcome.status == "failed"
    assert outcome.error_code == "UNSUPPORTED_DOCUMENT"
    verification.refresh_from_db()
    assert verification.status == VerificationStatus.FAILED
    assert verification.error_code == "UNSUPPORTED_DOCUMENT"
    assert verification.processing_attempts == 1
