"""Tests Lot 2 : enregistrement atomique, idempotent et sans double comptage des UsageRecord."""

import io
import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import DatabaseError, connections
from django.test import override_settings
from django.utils import timezone
from PIL import Image

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import Company, CompanyStatus
from apps.usage.exceptions import UsageValidationError
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageVerificationStatus,
)
from apps.usage.services.recording import (
    build_verification_idempotency_key,
    determine_billing_status,
    record_verification_usage,
    resolve_operation_type,
)
from apps.verifications.engine import (
    SCENARIO_PERFECT,
    SYNTHETIC_CNI_DECLARED_DATA,
    EngineProcessingResult,
    PermanentProcessingError,
    SimulatedDocumentEngine,
    TransientProcessingError,
)
from apps.verifications.models import (
    Verification,
    VerificationComparisonResult,
    VerificationDocumentType,
    VerificationMode,
    VerificationStatus,
)
from apps.verifications.services import processing as processing_service
from apps.verifications.services.processing import (
    ERROR_MAX_ATTEMPTS_EXCEEDED,
    acquire_verification_for_processing,
    mark_verification_completed,
    mark_verification_failed,
    register_verification_terminal_hook,
    run_verification_processing,
)
from apps.verifications.services.recovery import recover_stalled_verifications
from apps.verifications.services.verifications import submit_verification_with_documents


def _create_company(slug_suffix: str) -> Company:
    """Crée une entreprise active dédiée au test."""
    return Company.objects.create(
        name=f"Usage Rec Co {slug_suffix}",
        slug=f"usage-rec-{slug_suffix}-{uuid.uuid4().hex[:6]}",
        status=CompanyStatus.ACTIVE,
    )


def _make_uploaded_png(name: str) -> SimpleUploadedFile:
    """Construit une image PNG synthétique valide."""
    buf = io.BytesIO()
    Image.new("RGB", (240, 160), color=(30, 90, 150)).save(buf, format="PNG")
    return SimpleUploadedFile(name, buf.getvalue(), content_type="image/png")


def _create_ready_verification(
    company: Company,
    tmp_path: Path,
    *,
    environment: str = APIKeyEnvironment.LIVE,
    mode: str = VerificationMode.EXTRACTION,
    declared_data: dict[str, object] | None = None,
) -> Verification:
    """Crée une Verification pending avec recto/verso dans un stockage privé isolé."""
    declared_raw = json.dumps(declared_data) if declared_data is not None else None
    with (
        override_settings(PRIVATE_STORAGE_ROOT=tmp_path),
        patch("apps.verifications.services.verifications._enqueue_after_commit"),
    ):
        return submit_verification_with_documents(
            company=company,
            environment=environment,
            api_key_id=uuid.uuid4(),
            mode=mode,
            front_file=_make_uploaded_png("front.png"),
            back_file=_make_uploaded_png("back.png"),
            document_type=VerificationDocumentType.NATIONAL_ID,
            country="TG",
            declared_data_raw=declared_raw,
        )


class _RealProductionStubEngine:
    """Moteur factice non simulé (is_simulated=False) conforme au contrat v1.0."""

    engine_name = "stub_ocr_real"
    engine_version = "1.0.0"
    is_simulated = False

    def __init__(self, *, fail_times: int = 0, permanent: bool = False) -> None:
        self.fail_times = fail_times
        self.permanent = permanent
        self.calls = 0
        self._base = SimulatedDocumentEngine(scenario=SCENARIO_PERFECT)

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
        self.calls += 1
        if self.permanent:
            raise PermanentProcessingError("Erreur permanente simulée", code="ENGINE_BAD_IMAGE")
        if self.calls <= self.fail_times:
            raise TransientProcessingError("Erreur transitoire simulée", code="ENGINE_TEMP")
        sim_result = self._base.process_document(
            front_image,
            back_image,
            document_type=document_type,
            country=country,
            front_content_type=front_content_type,
            back_content_type=back_content_type,
        )
        return EngineProcessingResult(
            contract_version=sim_result.contract_version,
            engine_name=self.engine_name,
            engine_version=self.engine_version,
            is_simulated=False,
            fields=sim_result.fields,
            mrz=sim_result.mrz,
            quality=sim_result.quality,
            errors=[],
        )


def test_determine_billing_status_rules_and_operation_mapping() -> None:
    """Vérifie toutes les combinaisons de billing_status et le mapping extraction/verification."""
    assert (
        determine_billing_status(
            environment=APIKeyEnvironment.LIVE,
            verification_status=UsageVerificationStatus.COMPLETED,
            is_simulated=False,
        )
        == UsageBillingStatus.COUNTED
    )
    assert (
        determine_billing_status(
            environment=APIKeyEnvironment.LIVE,
            verification_status=UsageVerificationStatus.FAILED,
            is_simulated=False,
        )
        == UsageBillingStatus.PENDING_RULE
    )
    # Sandbox et/ou is_simulated -> toujours not_counted, quel que soit le statut terminal.
    for env in (APIKeyEnvironment.SANDBOX, APIKeyEnvironment.LIVE):
        for status in (UsageVerificationStatus.COMPLETED, UsageVerificationStatus.FAILED):
            if env == APIKeyEnvironment.LIVE:
                result = determine_billing_status(
                    environment=env,
                    verification_status=status,
                    is_simulated=True,
                )
            else:
                result = determine_billing_status(
                    environment=env,
                    verification_status=status,
                    is_simulated=False,
                )
            assert result == UsageBillingStatus.NOT_COUNTED

    assert resolve_operation_type(VerificationMode.EXTRACTION) == (
        UsageOperationType.DOCUMENT_EXTRACTION
    )
    assert resolve_operation_type(VerificationMode.VERIFICATION) == (
        UsageOperationType.DOCUMENT_VERIFICATION
    )
    with pytest.raises(UsageValidationError):
        resolve_operation_type("selfie_check")


@pytest.mark.django_db
def test_pipeline_completed_records_usage_for_live_and_sandbox(tmp_path: Path) -> None:
    """completed crée un UsageRecord (counted en live, not_counted en sandbox)."""
    company = _create_company("completed")
    real_engine = _RealProductionStubEngine()

    live_verif = _create_ready_verification(
        company,
        tmp_path,
        environment=APIKeyEnvironment.LIVE,
        mode=VerificationMode.VERIFICATION,
        declared_data=dict(SYNTHETIC_CNI_DECLARED_DATA),
    )
    sandbox_verif = _create_ready_verification(
        company,
        tmp_path,
        environment=APIKeyEnvironment.SANDBOX,
        mode=VerificationMode.EXTRACTION,
    )

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        outcome_live = run_verification_processing(live_verif.id, engine=real_engine)
        outcome_sandbox = run_verification_processing(sandbox_verif.id, engine=real_engine)

    assert outcome_live.status == VerificationStatus.COMPLETED
    assert outcome_sandbox.status == VerificationStatus.COMPLETED

    live_record = UsageRecord.objects.get(verification_id=live_verif.id)
    assert live_record.company_id == company.id
    assert live_record.environment == APIKeyEnvironment.LIVE
    assert live_record.operation_type == UsageOperationType.DOCUMENT_VERIFICATION
    assert live_record.verification_status == UsageVerificationStatus.COMPLETED
    assert live_record.comparison_result == VerificationComparisonResult.MATCH
    assert live_record.error_code == ""
    assert live_record.is_simulated is False
    assert live_record.units == 1
    assert live_record.billing_status == UsageBillingStatus.COUNTED
    assert live_record.idempotency_key == build_verification_idempotency_key(live_verif.id)
    assert live_record.occurred_at.tzinfo == UTC

    sandbox_record = UsageRecord.objects.get(verification_id=sandbox_verif.id)
    assert sandbox_record.environment == APIKeyEnvironment.SANDBOX
    assert sandbox_record.operation_type == UsageOperationType.DOCUMENT_EXTRACTION
    assert sandbox_record.verification_status == UsageVerificationStatus.COMPLETED
    assert sandbox_record.billing_status == UsageBillingStatus.NOT_COUNTED
    assert sandbox_record.units == 1


@pytest.mark.django_db
def test_pipeline_failed_records_pending_rule_in_live_and_not_counted_in_sandbox(
    tmp_path: Path,
) -> None:
    """Un échec terminal crée un UsageRecord (pending_rule en live, not_counted en sandbox)."""
    company = _create_company("failed")
    failing_engine = _RealProductionStubEngine(permanent=True)

    live_verif = _create_ready_verification(company, tmp_path, environment=APIKeyEnvironment.LIVE)
    sandbox_verif = _create_ready_verification(
        company,
        tmp_path,
        environment=APIKeyEnvironment.SANDBOX,
    )

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        assert run_verification_processing(live_verif.id, engine=failing_engine).status == "failed"
        assert (
            run_verification_processing(sandbox_verif.id, engine=failing_engine).status == "failed"
        )

    live_rec = UsageRecord.objects.get(verification_id=live_verif.id)
    assert live_rec.verification_status == UsageVerificationStatus.FAILED
    assert live_rec.billing_status == UsageBillingStatus.PENDING_RULE
    assert live_rec.error_code == "ENGINE_BAD_IMAGE"
    assert live_rec.comparison_result == ""
    assert live_rec.units == 1

    sandbox_rec = UsageRecord.objects.get(verification_id=sandbox_verif.id)
    assert sandbox_rec.verification_status == UsageVerificationStatus.FAILED
    assert sandbox_rec.billing_status == UsageBillingStatus.NOT_COUNTED


def _create_direct_verification(
    company: Company,
    *,
    status: str,
    processing_attempts: int = 1,
    processing_started_at: object | None = None,
    completed_at: object | None = None,
) -> Verification:
    """Crée directement une Verification en base pour tester les transitions atomiques."""
    now = timezone.now()
    return Verification.objects.create(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        api_key_id=uuid.uuid4(),
        mode=VerificationMode.EXTRACTION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        status=status,
        processing_attempts=processing_attempts,
        processing_started_at=processing_started_at,
        completed_at=completed_at,
        expires_at=now + timedelta(days=30),
    )


@pytest.mark.django_db(transaction=True)
def test_usage_insert_failure_rolls_back_terminal_transition_completely() -> None:
    """Panne d'insertion UsageRecord = rollback complet (zéro vérification orpheline)."""
    company = _create_company("rollback")
    verif_ok = _create_direct_verification(
        company,
        status=VerificationStatus.PROCESSING,
        processing_attempts=1,
        processing_started_at=timezone.now(),
    )
    verif_err = _create_direct_verification(
        company,
        status=VerificationStatus.PROCESSING,
        processing_attempts=1,
        processing_started_at=timezone.now(),
    )

    with patch(
        "apps.usage.services.recording.UsageRecord.objects.create",
        side_effect=DatabaseError("Panne simulée d'écriture UsageRecord"),
    ):
        with pytest.raises(DatabaseError, match="Panne simulée"):
            mark_verification_completed(verif_ok.id, expected_attempt=1)
        with pytest.raises(DatabaseError, match="Panne simulée"):
            mark_verification_failed(
                verif_err.id,
                expected_attempt=1,
                error_code="ENGINE_DOWN",
            )

    verif_ok.refresh_from_db()
    verif_err.refresh_from_db()
    # Les deux vérifications restent en processing (aucune transition terminale sans UsageRecord).
    assert verif_ok.status == VerificationStatus.PROCESSING
    assert verif_ok.completed_at is None
    assert verif_err.status == VerificationStatus.PROCESSING
    assert verif_err.failed_at is None
    assert UsageRecord.objects.filter(verification_id__in=[verif_ok.id, verif_err.id]).count() == 0
    assert (
        AuditLog.objects.filter(
            target_id__in=[verif_ok.id, verif_err.id],
            action__in=[AuditAction.VERIFICATION_COMPLETED, AuditAction.VERIFICATION_FAILED],
        ).count()
        == 0
    )


@pytest.mark.django_db(transaction=True)
def test_celery_retries_and_beat_recovery_never_double_count(tmp_path: Path) -> None:
    """Les retries Celery, le rattrapage Beat et la concurrence ne créent qu'un seul UsageRecord."""
    company = _create_company("retries")
    flaky_engine = _RealProductionStubEngine(fail_times=2)
    verif = _create_ready_verification(company, tmp_path, environment=APIKeyEnvironment.LIVE)

    # Tentatives 1 et 2 : erreurs transitoires -> 0 UsageRecord ; tentative 3 : succès -> 1 record.
    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        outcome_1 = run_verification_processing(verif.id, engine=flaky_engine)
        assert outcome_1.status == "retry_scheduled"
        assert UsageRecord.objects.filter(verification_id=verif.id).count() == 0

        outcome_2 = run_verification_processing(verif.id, engine=flaky_engine)
        assert outcome_2.status == "retry_scheduled"
        assert UsageRecord.objects.filter(verification_id=verif.id).count() == 0

        outcome_3 = run_verification_processing(verif.id, engine=flaky_engine)
        assert outcome_3.status == "completed"
        assert UsageRecord.objects.filter(verification_id=verif.id).count() == 1

    # Appels concurrents répétés sur record_verification_usage -> aucun doublon.
    verif.refresh_from_db()

    def _call_concurrent(_: int) -> bool:
        try:
            _, created = record_verification_usage(verif)
            return created
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_call_concurrent, range(6)))
    assert all(created is False for created in results)
    assert UsageRecord.objects.filter(verification_id=verif.id).count() == 1

    # Rattrapage Beat au plafond -> exactement 1 UsageRecord (failed / pending_rule).
    stalled = _create_direct_verification(
        company,
        status=VerificationStatus.PROCESSING,
        processing_attempts=4,
        processing_started_at=timezone.now() - timedelta(minutes=20),
    )
    summary_1 = recover_stalled_verifications(now=timezone.now())
    summary_2 = recover_stalled_verifications(now=timezone.now())

    assert summary_1.failed_processing == 1
    assert summary_2.failed_processing == 0
    rec = UsageRecord.objects.get(verification_id=stalled.id)
    assert rec.verification_status == UsageVerificationStatus.FAILED
    assert rec.error_code == ERROR_MAX_ATTEMPTS_EXCEEDED
    assert rec.billing_status == UsageBillingStatus.PENDING_RULE
    assert UsageRecord.objects.filter(verification_id=stalled.id).count() == 1


@pytest.mark.django_db
def test_acquire_cap_exceeded_records_usage_and_non_terminal_is_rejected() -> None:
    """Le plafond dans acquire crée un UsageRecord ; une vérification non terminale est rejetée."""
    company = _create_company("cap")
    pending_at_cap = _create_direct_verification(
        company,
        status=VerificationStatus.PENDING,
        processing_attempts=4,
    )
    with pytest.raises(UsageValidationError):
        record_verification_usage(pending_at_cap)

    assert acquire_verification_for_processing(pending_at_cap.id) is None
    rec = UsageRecord.objects.get(verification_id=pending_at_cap.id)
    assert rec.verification_status == UsageVerificationStatus.FAILED
    assert rec.billing_status == UsageBillingStatus.PENDING_RULE
    assert rec.error_code == ERROR_MAX_ATTEMPTS_EXCEEDED


@pytest.mark.django_db
def test_existing_verification_with_different_idempotency_key_raises_conflict() -> None:
    """Un verification_id existant avec une autre idempotency_key lève une erreur explicite."""
    company = _create_company("idempotency-conflict")
    verif = _create_direct_verification(
        company,
        status=VerificationStatus.COMPLETED,
        processing_attempts=1,
        processing_started_at=timezone.now(),
        completed_at=timezone.now(),
    )
    UsageRecord.objects.create(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        verification_id=verif.id,
        api_key_id=verif.api_key_id,
        idempotency_key=f"legacy-other-key:{verif.id}",
        operation_type=UsageOperationType.DOCUMENT_EXTRACTION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        verification_status=UsageVerificationStatus.COMPLETED,
        comparison_result="",
        error_code="",
        is_simulated=False,
        units=1,
        billing_status=UsageBillingStatus.COUNTED,
        occurred_at=timezone.now(),
    )

    with pytest.raises(UsageValidationError) as exc_info:
        record_verification_usage(verif)

    assert exc_info.value.code == "USAGE_IDEMPOTENCY_CONFLICT"
    assert exc_info.value.http_status == 409
    assert UsageRecord.objects.filter(verification_id=verif.id).count() == 1


@pytest.mark.django_db(transaction=True)
def test_post_commit_webhook_hook_failure_never_rolls_back_usage_record() -> None:
    """Une panne du hook webhook post-commit n'annule jamais ni la transition ni le UsageRecord."""
    company = _create_company("webhook-failure")
    verif = _create_direct_verification(
        company,
        status=VerificationStatus.PROCESSING,
        processing_attempts=1,
        processing_started_at=timezone.now(),
    )
    hook_calls: list[uuid.UUID] = []

    def _failing_webhook_hook(target: Verification) -> None:
        hook_calls.append(target.id)
        raise RuntimeError("Panne simulée du dispatch webhook post-commit")

    previous_hook = processing_service._verification_terminal_hook
    register_verification_terminal_hook(_failing_webhook_hook)
    try:
        updated = mark_verification_completed(verif.id, expected_attempt=1)
    finally:
        register_verification_terminal_hook(previous_hook)

    assert updated is True
    assert hook_calls == [verif.id]
    verif.refresh_from_db()
    assert verif.status == VerificationStatus.COMPLETED
    rec = UsageRecord.objects.get(verification_id=verif.id)
    assert rec.verification_status == UsageVerificationStatus.COMPLETED
    assert rec.billing_status == UsageBillingStatus.COUNTED
