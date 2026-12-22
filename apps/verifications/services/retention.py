"""Service de purge périodique et idempotente des documents d'identité expirés."""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.verifications.exceptions import PrivateStorageError
from apps.verifications.models import Verification, VerificationDocument, VerificationStatus
from apps.verifications.services.storage import (
    delete_private_document,
    get_private_storage_root,
    resolve_private_storage_path,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RetentionPurgeSummary:
    """Compteurs non sensibles d'une passe de purge des documents expirés."""

    purged_verifications: int = 0
    deleted_documents: int = 0
    deleted_files: int = 0
    skipped: int = 0
    errors: int = 0


@dataclass(frozen=True)
class _SinglePurgeResult:
    """Résultat interne de la purge d'une seule vérification."""

    status: str
    deleted_documents: int = 0
    deleted_files: int = 0


def _get_purge_batch_size() -> int:
    """Retourne la taille de lot maximale par exécution de purge."""
    return max(1, int(getattr(settings, "VERIFICATION_PURGE_BATCH_SIZE", 100)))


def _cleanup_empty_verification_directory(storage_keys: list[str]) -> None:
    """Supprime au mieux le sous-répertoire vide d'une vérification dans le stockage privé."""
    if not storage_keys:
        return
    try:
        root = get_private_storage_root()
        verif_dir = resolve_private_storage_path(storage_keys[0]).parent
    except PrivateStorageError:
        return
    if verif_dir == root or not verif_dir.is_relative_to(root):
        return
    try:
        Path(verif_dir).rmdir()
    except OSError:
        # Répertoire déjà absent ou non vide : ignoré sans bloquer la purge.
        pass


def _delete_documents_files_on_disk(
    verification_id: uuid.UUID,
    documents: list[VerificationDocument],
) -> tuple[bool, int]:
    """Supprime tous les fichiers sur disque avant toute suppression en base.

    Retourne (True, deleted_files_count) si chaque fichier a été supprimé ou était déjà
    absent ; retourne (False, deleted_files_count) en cas d'erreur d'E/S afin de préserver
    les lignes en base pour une reprise ultérieure.
    """
    deleted_files = 0
    for doc in documents:
        try:
            if delete_private_document(doc.storage_key):
                deleted_files += 1
        except PrivateStorageError as exc:
            # Ne jamais logger la clé de stockage ni le chemin complet du fichier.
            logger.error(
                "Échec de suppression disque (code=%s) lors de la purge pour verification_id=%s.",
                exc.code,
                verification_id,
            )
            return False, deleted_files
    return True, deleted_files


def _purge_single_verification_documents(
    verification_id: uuid.UUID,
    *,
    current_time: datetime,
) -> _SinglePurgeResult:
    """Purge atomiquement fichiers puis lignes VerificationDocument en conservant Verification."""
    with transaction.atomic():
        verification = (
            Verification.objects.select_for_update(skip_locked=True)
            .filter(
                pk=verification_id,
                expires_at__lte=current_time,
                documents_purged_at__isnull=True,
            )
            .exclude(status=VerificationStatus.PROCESSING)
            .first()
        )
        if verification is None:
            return _SinglePurgeResult(status="skipped")

        documents = list(
            VerificationDocument.objects.for_tenant(
                verification.company_id,
                verification.environment,
            ).filter(verification_id=verification.id)
        )
        # Ordre obligatoire : suppression physique sur disque AVANT suppression des lignes DB.
        files_ok, deleted_files = _delete_documents_files_on_disk(verification.id, documents)
        if not files_ok:
            return _SinglePurgeResult(status="error")

        storage_keys = [doc.storage_key for doc in documents]
        deleted_rows, _ = (
            VerificationDocument.objects.for_tenant(
                verification.company_id,
                verification.environment,
            )
            .filter(verification_id=verification.id)
            .delete()
        )

        # Filet de sécurité : efface aussi declared_data_encrypted si le dossier a expiré
        # sans atteindre d'état final, tout en conservant Verification et les verdicts.
        had_declared_data = bool(verification.declared_data_encrypted)
        verification.documents_purged_at = current_time
        verification.declared_data_encrypted = ""
        verification.declared_data_key_version = None
        verification.save(
            update_fields=[
                "documents_purged_at",
                "declared_data_encrypted",
                "declared_data_key_version",
                "updated_at",
            ]
        )

        record_audit_event(
            action=AuditAction.VERIFICATION_DOCUMENTS_PURGED,
            actor_type=AuditActorType.SYSTEM,
            company=verification.company_id,
            target_type="verification",
            target=verification,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "environment": verification.environment,
                "deleted_documents_count": deleted_rows,
                "deleted_files_count": deleted_files,
                "declared_data_purged": had_declared_data,
            },
        )

    _cleanup_empty_verification_directory(storage_keys)
    return _SinglePurgeResult(
        status="purged",
        deleted_documents=deleted_rows,
        deleted_files=deleted_files,
    )


def purge_expired_verification_documents(
    *,
    now: datetime | None = None,
    batch_size: int | None = None,
) -> RetentionPurgeSummary:
    """Supprime par lots les documents expirés (jamais en processing, strictement idempotent)."""
    current_time = now or timezone.now()
    limit = max(1, int(batch_size)) if batch_size is not None else _get_purge_batch_size()

    candidate_ids = list(
        Verification.objects.filter(
            expires_at__lte=current_time,
            documents_purged_at__isnull=True,
        )
        .exclude(status=VerificationStatus.PROCESSING)
        .order_by("expires_at")
        .values_list("id", flat=True)[:limit]
    )

    purged_verifications = 0
    deleted_documents = 0
    deleted_files = 0
    skipped = 0
    errors = 0

    for verification_id in candidate_ids:
        result = _purge_single_verification_documents(
            verification_id,
            current_time=current_time,
        )
        if result.status == "purged":
            purged_verifications += 1
            deleted_documents += result.deleted_documents
            deleted_files += result.deleted_files
        elif result.status == "skipped":
            skipped += 1
        else:
            errors += 1

    summary = RetentionPurgeSummary(
        purged_verifications=purged_verifications,
        deleted_documents=deleted_documents,
        deleted_files=deleted_files,
        skipped=skipped,
        errors=errors,
    )
    if summary.purged_verifications or summary.errors:
        logger.info(
            "Passe de purge de rétention terminée : purged_verifications=%s "
            "deleted_documents=%s deleted_files=%s skipped=%s errors=%s.",
            summary.purged_verifications,
            summary.deleted_documents,
            summary.deleted_files,
            summary.skipped,
            summary.errors,
        )
    return summary
