"""Services métier isolés par tenant pour les vérifications et le stockage privé."""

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
from apps.verifications.services.crypto import encrypt_declared_data
from apps.verifications.services.declared_data import parse_and_validate_declared_data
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
    """Extrait les métadonnées sûres de requête pour AuditLog sans valeurs sensibles."""
    if not request_meta:
        return {"ip_address": None, "user_agent": "", "request_id": ""}
    return {
        "ip_address": request_meta.get("ip_address"),
        "user_agent": request_meta.get("user_agent") or "",
        "request_id": request_meta.get("request_id") or "",
    }


def _validate_environment(environment: str) -> str:
    """Valide que l'environnement est strictement sandbox ou live."""
    if environment not in APIKeyEnvironment.values:
        raise VerificationValidationError(
            "Environnement de vérification invalide.",
            code="INVALID_ENVIRONMENT",
        )
    return environment


def validate_external_reference(external_reference: str | None) -> str:
    """Valide une référence externe (128 caractères max, imprimables uniquement)."""
    raw_ref = "" if external_reference is None else external_reference
    if not isinstance(raw_ref, str):
        raise VerificationValidationError(
            "La référence externe doit être une chaîne de caractères.",
            code="INVALID_EXTERNAL_REFERENCE",
        )
    if any(not ch.isprintable() for ch in raw_ref):
        raise VerificationValidationError(
            "La référence externe contient des caractères non autorisés.",
            code="INVALID_EXTERNAL_REFERENCE",
        )
    cleaned_ref = raw_ref.strip()
    if len(cleaned_ref) > MAX_EXTERNAL_REFERENCE_LENGTH:
        raise VerificationValidationError(
            "La référence externe dépasse la taille maximale autorisée.",
            code="INVALID_EXTERNAL_REFERENCE",
        )
    return cleaned_ref


def _validate_verification_parameters(
    *,
    environment: str,
    mode: str,
    document_type: str,
    country: str,
    external_reference: str,
) -> tuple[str, str, str, str, str]:
    """Valide et normalise les métadonnées requises pour créer une vérification."""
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

    cleaned_ref = validate_external_reference(external_reference)
    return valid_env, mode, document_type, normalized_country, cleaned_ref


def _compute_retention_expiry(created_at: datetime) -> datetime:
    """Calcule la date d'expiration provisoire depuis VERIFICATION_DOCUMENT_RETENTION_DAYS."""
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
    """Crée un dossier Verification pending cloisonné par (company, environment) avec audit."""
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
    """Retourne un QuerySet strictement cloisonné sur (company, environment)."""
    valid_env = _validate_environment(environment)
    return Verification.objects.for_tenant(company.id, valid_env)


def filter_verifications_for_tenant(
    *,
    company: Company,
    environment: str,
    status_filter: str | None = None,
    external_reference: str | None = None,
) -> VerificationQuerySet:
    """Filtre les vérifications d'un tenant par statut et référence externe."""
    queryset = list_verifications_for_tenant(
        company=company,
        environment=environment,
    ).prefetch_related("documents")

    if status_filter is not None and status_filter != "":
        if status_filter not in VerificationStatus.values:
            raise VerificationValidationError(
                "Filtre de statut invalide.",
                code="INVALID_STATUS_FILTER",
            )
        queryset = queryset.filter(status=status_filter)

    if external_reference is not None and external_reference != "":
        cleaned_ref = validate_external_reference(external_reference)
        queryset = queryset.filter(external_reference=cleaned_ref)

    return queryset


def get_verification_for_tenant(
    *,
    company: Company,
    environment: str,
    verification_id: uuid.UUID,
) -> Verification:
    """Récupère une Verification dans (company, environment) ; lève 404 sinon."""
    valid_env = _validate_environment(environment)
    verification = (
        Verification.objects.for_tenant(company.id, valid_env)
        .prefetch_related("documents")
        .filter(pk=verification_id)
        .first()
    )
    if verification is None:
        raise VerificationNotFoundError()
    return verification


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
    """Ajoute un événement d'audit verification.rejected sans contenu documentaire ni PII."""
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
    """Persiste VerificationDocument et AuditLog atomiquement sous verrou tenant."""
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
    """Suppression au mieux d'un fichier privé écrit lorsque la persistance base échoue."""
    try:
        delete_private_document(storage_key)
    except Exception:
        logger.error("Échec de suppression du document privé orphelin après erreur base.")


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
    """Valide la face et les octets image, en journalisant verification.rejected en erreur."""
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
    """Valide, stocke atomiquement en privé et enregistre un document de vérification.

    Si l'insertion en base échoue après l'écriture disque (par exemple en cas de doublon de
    face ou d'erreur base inattendue), le fichier privé fraîchement écrit est supprimé afin
    qu'aucun document orphelin ne reste sur disque.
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
    """Lit les octets bruts d'un document uniquement dans le (company, environment) appelant."""
    valid_env = _validate_environment(environment)
    document = (
        VerificationDocument.objects.for_tenant(company.id, valid_env)
        .filter(verification_id=verification_id, pk=document_id)
        .first()
    )
    if document is None:
        raise VerificationNotFoundError("Document introuvable.")
    return read_private_document(document.storage_key)


def record_submission_rejection_audit(
    *,
    company: Company,
    environment: str,
    api_key_id: uuid.UUID,
    document_side: str,
    reason_code: str,
    request_meta: dict[str, Any] | None,
) -> None:
    """Enregistre un rejet de soumission dans AuditLog sans données personnelles."""
    record_audit_event(
        action=AuditAction.VERIFICATION_REJECTED,
        actor_type=AuditActorType.API_KEY,
        actor_api_key=api_key_id,
        company=company,
        target_type="verification",
        target=None,
        outcome=AuditOutcome.DENIED,
        metadata={
            "environment": environment,
            "document_side": document_side,
            "reason": reason_code,
        },
        **_extract_audit_request_meta(request_meta),
    )


def _cleanup_orphan_files(storage_keys: list[str]) -> None:
    """Supprime tous les fichiers déjà écrits lorsqu'une soumission échoue."""
    for storage_key in reversed(storage_keys):
        _cleanup_orphan_file(storage_key)


def _validate_pair_before_storage(
    *,
    front_file: DocumentSource,
    back_file: DocumentSource,
) -> tuple[ValidatedDocument, ValidatedDocument, str]:
    """Valide recto et verso en mémoire avant toute écriture disque ou base."""
    current_side = VerificationDocumentSide.FRONT
    try:
        validated_front = validate_document_input(front_file)
        current_side = VerificationDocumentSide.BACK
        validated_back = validate_document_input(back_file)
    except VerificationValidationError as exc:
        exc.failed_side = current_side  # type: ignore[attr-defined]
        raise
    return validated_front, validated_back, current_side


def _persist_submitted_verification(
    *,
    company: Company,
    environment: str,
    api_key_id: uuid.UUID,
    verification_id: uuid.UUID,
    mode: str,
    document_type: str,
    country: str,
    external_reference: str,
    declared_data_encrypted: str,
    declared_data_key_version: int | None,
    declared_fields_count: int,
    current_time: datetime,
    expires_at: datetime,
    documents_to_create: list[tuple[uuid.UUID, str, str, ValidatedDocument]],
    request_meta: dict[str, Any] | None,
) -> Verification:
    """Persiste la vérification, ses 2 documents et les entrées AuditLog en une transaction."""
    audit_meta = _extract_audit_request_meta(request_meta)
    with transaction.atomic():
        verification = Verification.objects.create(
            id=verification_id,
            company=company,
            environment=environment,
            api_key_id=api_key_id,
            mode=mode,
            document_type=document_type,
            country=country,
            external_reference=external_reference,
            status=VerificationStatus.PENDING,
            declared_data_encrypted=declared_data_encrypted,
            declared_data_key_version=declared_data_key_version,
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
                "environment": environment,
                "mode": mode,
                "document_type": document_type,
                "country": country,
                "has_declared_data": bool(declared_data_encrypted),
                "declared_fields_count": declared_fields_count,
            },
            **audit_meta,
        )
        for doc_id, side, storage_key, validated in documents_to_create:
            document = VerificationDocument.objects.create(
                id=doc_id,
                verification=verification,
                document_side=side,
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
                    "verification_id": verification.id,
                    "document_side": side,
                    "content_type": validated.content_type,
                    "size_bytes": validated.size_bytes,
                },
                **audit_meta,
            )
        # Met en file la tâche Celery uniquement après COMMIT PostgreSQL (jamais avant).
        transaction.on_commit(lambda: _enqueue_after_commit(verification.id))
        return verification


def _enqueue_after_commit(verification_id: uuid.UUID) -> None:
    """Callback transaction.on_commit déléguant l'enfilement au service de traitement."""
    from apps.verifications.services.processing import enqueue_verification_processing

    enqueue_verification_processing(verification_id)


def _build_prepared_documents(
    *,
    company_id: uuid.UUID,
    environment: str,
    verification_id: uuid.UUID,
    validated_front: ValidatedDocument,
    validated_back: ValidatedDocument,
) -> list[tuple[uuid.UUID, str, str, ValidatedDocument]]:
    """Construit les identifiants et clés serveur privées pour recto et verso validés."""
    prepared: list[tuple[uuid.UUID, str, str, ValidatedDocument]] = []
    for side, validated in (
        (VerificationDocumentSide.FRONT, validated_front),
        (VerificationDocumentSide.BACK, validated_back),
    ):
        doc_id = uuid.uuid4()
        storage_key = build_document_storage_key(
            company_id=company_id,
            environment=environment,
            verification_id=verification_id,
            document_id=doc_id,
            content_type=validated.content_type,
        )
        prepared.append((doc_id, side, storage_key, validated))
    return prepared


def submit_verification_with_documents(
    *,
    company: Company,
    environment: str,
    api_key_id: uuid.UUID,
    mode: str,
    front_file: DocumentSource,
    back_file: DocumentSource,
    document_type: str = VerificationDocumentType.NATIONAL_ID,
    country: str = "TG",
    external_reference: str = "",
    declared_data_raw: str | None = None,
    request_meta: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> Verification:
    """Valide métadonnées, declared_data et recto/verso avant stockage privé et enfilement.

    En mode `verification`, `declared_data` est validé avec ses 4 champs obligatoires puis
    chiffré au repos avec la clé Fernet versionnée active. En mode `extraction`,
    `declared_data` est refusé (`DECLARED_DATA_NOT_ALLOWED`). En cas d'échec après écriture
    disque, tout fichier écrit est supprimé et aucune ligne n'est créée en base.
    """
    valid_env = _validate_environment(environment)
    try:
        valid_env, valid_mode, valid_doc_type, valid_country, cleaned_ref = (
            _validate_verification_parameters(
                environment=valid_env,
                mode=mode,
                document_type=document_type,
                country=country,
                external_reference=external_reference,
            )
        )
        normalized_declared = parse_and_validate_declared_data(
            declared_data_raw,
            mode=valid_mode,
        )
        validated_front, validated_back, _ = _validate_pair_before_storage(
            front_file=front_file,
            back_file=back_file,
        )
    except VerificationValidationError as exc:
        record_submission_rejection_audit(
            company=company,
            environment=valid_env,
            api_key_id=api_key_id,
            document_side=getattr(exc, "failed_side", "metadata"),
            reason_code=exc.code,
            request_meta=request_meta,
        )
        raise

    declared_data_encrypted = ""
    declared_data_key_version: int | None = None
    declared_fields_count = 0
    if normalized_declared is not None:
        declared_fields_count = len(normalized_declared)
        declared_data_encrypted, declared_data_key_version = encrypt_declared_data(
            normalized_declared
        )
        del normalized_declared

    current_time = now or timezone.now()
    expires_at = _compute_retention_expiry(current_time)
    verification_id = uuid.uuid4()
    prepared_docs = _build_prepared_documents(
        company_id=company.id,
        environment=valid_env,
        verification_id=verification_id,
        validated_front=validated_front,
        validated_back=validated_back,
    )

    written_keys: list[str] = []
    try:
        for _, _, storage_key, validated in prepared_docs:
            write_private_document(storage_key, validated.content)
            written_keys.append(storage_key)

        _persist_submitted_verification(
            company=company,
            environment=valid_env,
            api_key_id=api_key_id,
            verification_id=verification_id,
            mode=valid_mode,
            document_type=valid_doc_type,
            country=valid_country,
            external_reference=cleaned_ref,
            declared_data_encrypted=declared_data_encrypted,
            declared_data_key_version=declared_data_key_version,
            declared_fields_count=declared_fields_count,
            current_time=current_time,
            expires_at=expires_at,
            documents_to_create=prepared_docs,
            request_meta=request_meta,
        )
    except BaseException:
        _cleanup_orphan_files(written_keys)
        raise

    return get_verification_for_tenant(
        company=company,
        environment=valid_env,
        verification_id=verification_id,
    )
