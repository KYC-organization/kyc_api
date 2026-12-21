"""Tenant-isolated business services for creating verifications and storing private documents."""

import logging
import re
import uuid
from datetime import datetime, timedelta
from typing import Any

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.models import Company
from apps.verifications.exceptions import (
    VerificationNotFoundError,
    VerificationValidationError,
)
from apps.verifications.models import (
    Verification,
    VerificationDocument,
    VerificationDocumentSide,
    VerificationDocumentType,
    VerificationMode,
    VerificationQuerySet,
    VerificationStatus,
)
from apps.verifications.services.storage import (
    build_document_storage_key,
    delete_private_document,
    read_private_document,
    write_private_document,
)
from apps.verifications.services.validation import (
    DocumentSource,
    ValidatedDocument,
    validate_document_input,
)

logger = logging.getLogger(__name__)

_ISO_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
MAX_EXTERNAL_REFERENCE_LENGTH = 128


def _extract_audit_request_meta(request_meta: dict[str, Any] | None) -> dict[str, Any]:
    """Extract safe request metadata fields for AuditLog without sensitive values."""
    if not request_meta:
        return {"ip_address": None, "user_agent": "", "request_id": ""}
    return {
        "ip_address": request_meta.get("ip_address"),
        "user_agent": request_meta.get("user_agent") or "",
        "request_id": request_meta.get("request_id") or "",
    }


def _validate_environment(environment: str) -> str:
    """Validate that environment is strictly sandbox or live."""
    if environment not in APIKeyEnvironment.values:
        raise VerificationValidationError(
            "Environnement de vérification invalide.",
            code="INVALID_ENVIRONMENT",
        )
    return environment


def _validate_verification_parameters(
    *,
    environment: str,
    mode: str,
    document_type: str,
    country: str,
    external_reference: str,
) -> tuple[str, str, str, str, str]:
    """Validate and normalize metadata required to create a Verification dossier."""
    valid_env = _validate_environment(environment)
    if mode not in VerificationMode.values:
        raise VerificationValidationError("Mode de vérification invalide.", code="INVALID_MODE")
    if document_type not in VerificationDocumentType.values:
        raise VerificationValidationError(
            "Type de document non pris en charge.",
            code="INVALID_DOCUMENT_TYPE",
        )

    normalized_country = (country or "").strip().upper()
    if not _ISO_COUNTRY_RE.fullmatch(normalized_country):
        raise VerificationValidationError(
            "Code pays ISO-3166 alpha-2 invalide.",
            code="INVALID_COUNTRY",
        )

    cleaned_ref = (external_reference or "").strip()
    if len(cleaned_ref) > MAX_EXTERNAL_REFERENCE_LENGTH:
        raise VerificationValidationError(
            "La référence externe dépasse la taille maximale autorisée.",
            code="INVALID_EXTERNAL_REFERENCE",
        )
    return valid_env, mode, document_type, normalized_country, cleaned_ref


def _compute_retention_expiry(created_at: datetime) -> datetime:
    """Compute provisional retention expiry timestamp from VERIFICATION_DOCUMENT_RETENTION_DAYS."""
    retention_days = int(getattr(settings, "VERIFICATION_DOCUMENT_RETENTION_DAYS", 30))
    if retention_days < 1:
        raise VerificationValidationError(
            "Durée de rétention invalide.",
            code="INVALID_RETENTION_CONFIG",
        )
    return created_at + timedelta(days=retention_days)


def create_verification(
    *,
    company: Company,
    environment: str,
    api_key_id: uuid.UUID,
    mode: str,
    document_type: str = VerificationDocumentType.NATIONAL_ID,
    country: str = "TG",
    external_reference: str = "",
    request_meta: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> Verification:
    """Create a pending Verification dossier scoped to (company, environment) with audit log."""
    valid_env, valid_mode, valid_doc_type, valid_country, cleaned_ref = (
        _validate_verification_parameters(
            environment=environment,
            mode=mode,
            document_type=document_type,
            country=country,
            external_reference=external_reference,
        )
    )
    current_time = now or timezone.now()
    expires_at = _compute_retention_expiry(current_time)

    with transaction.atomic():
        verification = Verification.objects.create(
            company=company,
            environment=valid_env,
            api_key_id=api_key_id,
            mode=valid_mode,
            document_type=valid_doc_type,
            country=valid_country,
            external_reference=cleaned_ref,
            status=VerificationStatus.PENDING,
            created_at=current_time,
            expires_at=expires_at,
        )
        record_audit_event(
            action=AuditAction.VERIFICATION_CREATED,
            actor_type=AuditActorType.API_KEY,
            actor_api_key=api_key_id,
            company=company,
            target_type="verification",
            target=verification,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "environment": valid_env,
                "mode": valid_mode,
                "document_type": valid_doc_type,
                "country": valid_country,
            },
            **_extract_audit_request_meta(request_meta),
        )
    return verification


def list_verifications_for_tenant(
    *,
    company: Company,
    environment: str,
) -> VerificationQuerySet:
    """Return a QuerySet strictly scoped to (company, environment)."""
    valid_env = _validate_environment(environment)
    return Verification.objects.for_tenant(company.id, valid_env)


def get_verification_for_tenant(
    *,
    company: Company,
    environment: str,
    verification_id: uuid.UUID,
) -> Verification:
    """Fetch a Verification strictly within (company, environment); raise 404 otherwise."""
    valid_env = _validate_environment(environment)
    try:
        return Verification.objects.get_for_tenant(company.id, valid_env, verification_id)
    except Verification.DoesNotExist as exc:
        raise VerificationNotFoundError() from exc


def _record_rejection_audit(
    *,
    company: Company,
    environment: str,
    api_key_id: uuid.UUID,
    verification: Verification,
    document_side: str,
    reason_code: str,
    request_meta: dict[str, Any] | None,
) -> None:
    """Append a sanitized verification.rejected audit entry without document content or PII."""
    record_audit_event(
        action=AuditAction.VERIFICATION_REJECTED,
        actor_type=AuditActorType.API_KEY,
        actor_api_key=api_key_id,
        company=company,
        target_type="verification",
        target=verification,
        outcome=AuditOutcome.DENIED,
        metadata={
            "environment": environment,
            "document_side": document_side,
            "reason": reason_code,
        },
        **_extract_audit_request_meta(request_meta),
    )


def _persist_document_record(
    *,
    company: Company,
    environment: str,
    api_key_id: uuid.UUID,
    verification_id: uuid.UUID,
    document_id: uuid.UUID,
    document_side: str,
    storage_key: str,
    validated: ValidatedDocument,
    request_meta: dict[str, Any] | None,
) -> VerificationDocument:
    """Persist VerificationDocument and AuditLog atomically under tenant-scoped lock."""
    with transaction.atomic():
        locked_verification = (
            Verification.objects.select_for_update()
            .for_tenant(company.id, environment)
            .filter(pk=verification_id)
            .first()
        )
        if locked_verification is None:
            raise VerificationNotFoundError()

        document = VerificationDocument.objects.create(
            id=document_id,
            verification=locked_verification,
            document_side=document_side,
            storage_key=storage_key,
            content_type=validated.content_type,
            size_bytes=validated.size_bytes,
            sha256=validated.sha256,
        )
        record_audit_event(
            action=AuditAction.VERIFICATION_DOCUMENT_STORED,
            actor_type=AuditActorType.API_KEY,
            actor_api_key=api_key_id,
            company=company,
            target_type="verification_document",
            target=document,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "environment": environment,
                "verification_id": locked_verification.id,
                "document_side": document_side,
                "content_type": validated.content_type,
                "size_bytes": validated.size_bytes,
            },
            **_extract_audit_request_meta(request_meta),
        )
        return document


def _cleanup_orphan_file(storage_key: str) -> None:
    """Best-effort removal of a written private file when DB persistence fails."""
    try:
        delete_private_document(storage_key)
    except Exception:
        logger.error("Failed to remove orphan private document after database error.")


def _validate_document_submission(
    *,
    company: Company,
    environment: str,
    api_key_id: uuid.UUID,
    verification: Verification,
    document_side: str,
    file_data: DocumentSource,
    request_meta: dict[str, Any] | None,
) -> ValidatedDocument:
    """Validate document side and raw image bytes, emitting verification.rejected on error."""
    if document_side not in VerificationDocumentSide.values:
        _record_rejection_audit(
            company=company,
            environment=environment,
            api_key_id=api_key_id,
            verification=verification,
            document_side="invalid",
            reason_code="INVALID_DOCUMENT_SIDE",
            request_meta=request_meta,
        )
        raise VerificationValidationError(
            "Face de document non autorisée.",
            code="INVALID_DOCUMENT_SIDE",
        )

    try:
        return validate_document_input(file_data)
    except VerificationValidationError as exc:
        _record_rejection_audit(
            company=company,
            environment=environment,
            api_key_id=api_key_id,
            verification=verification,
            document_side=document_side,
            reason_code=exc.code,
            request_meta=request_meta,
        )
        raise


def store_verification_document(
    *,
    company: Company,
    environment: str,
    api_key_id: uuid.UUID,
    verification_id: uuid.UUID,
    document_side: str,
    file_data: DocumentSource,
    request_meta: dict[str, Any] | None = None,
) -> VerificationDocument:
    """Validate, atomically store in private storage, and register a verification document.

    If database insertion fails after writing to disk (for example on a duplicate side
    collision or unexpected DB error), the newly written private file is deleted so no
    orphan document remains on disk.
    """
    valid_env = _validate_environment(environment)
    verification = get_verification_for_tenant(
        company=company,
        environment=valid_env,
        verification_id=verification_id,
    )
    validated = _validate_document_submission(
        company=company,
        environment=valid_env,
        api_key_id=api_key_id,
        verification=verification,
        document_side=document_side,
        file_data=file_data,
        request_meta=request_meta,
    )

    document_id = uuid.uuid4()
    storage_key = build_document_storage_key(
        company_id=company.id,
        environment=valid_env,
        verification_id=verification.id,
        document_id=document_id,
        content_type=validated.content_type,
    )
    write_private_document(storage_key, validated.content)
    try:
        return _persist_document_record(
            company=company,
            environment=valid_env,
            api_key_id=api_key_id,
            verification_id=verification.id,
            document_id=document_id,
            document_side=document_side,
            storage_key=storage_key,
            validated=validated,
            request_meta=request_meta,
        )
    except IntegrityError as exc:
        _cleanup_orphan_file(storage_key)
        if "uq_verif_doc_verif_side" in str(exc):
            _record_rejection_audit(
                company=company,
                environment=valid_env,
                api_key_id=api_key_id,
                verification=verification,
                document_side=document_side,
                reason_code="DUPLICATE_DOCUMENT_SIDE",
                request_meta=request_meta,
            )
            raise VerificationValidationError(
                "Un document est déjà enregistré pour cette face.",
                code="DUPLICATE_DOCUMENT_SIDE",
                http_status=409,
            ) from exc
        raise
    except BaseException:
        _cleanup_orphan_file(storage_key)
        raise


def read_verification_document_bytes(
    *,
    company: Company,
    environment: str,
    verification_id: uuid.UUID,
    document_id: uuid.UUID,
) -> bytes:
    """Read raw document bytes exclusively within the caller's (company, environment) scope."""
    valid_env = _validate_environment(environment)
    document = (
        VerificationDocument.objects.for_tenant(company.id, valid_env)
        .filter(verification_id=verification_id, pk=document_id)
        .first()
    )
    if document is None:
        raise VerificationNotFoundError("Document introuvable.")
    return read_private_document(document.storage_key)
