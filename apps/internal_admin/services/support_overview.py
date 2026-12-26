"""Services support pour la fiche entreprise et les notes internes append-only."""

import logging
import uuid
from typing import Any

from django.db import transaction
from django.db.models import Count, F, Q, QuerySet
from django.utils import timezone

from apps.api_keys.models import APIKey, APIKeyEnvironment, APIKeyStatus
from apps.audit_logs.models import AuditAction
from apps.billing.models import Invoice, InvoiceStatus
from apps.billing.services.pricing import get_active_company_assignment
from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    Membership,
    MembershipStatus,
)
from apps.internal_admin.exceptions import InternalAdminValidationError
from apps.internal_admin.models import InternalSupportNote, InternalSupportNoteCategory
from apps.internal_admin.services.common import (
    get_company_or_404,
    parse_optional_enum,
    parse_optional_uuid,
    record_internal_admin_audit,
)
from apps.webhooks.models import WebhookEndpoint

logger = logging.getLogger(__name__)
MAX_SUPPORT_NOTE_BODY_LENGTH = 2000


def serialize_support_note(note: InternalSupportNote) -> dict[str, Any]:
    """Sérialise une note support interne (jamais exposée aux clients)."""
    return {
        "id": str(note.id),
        "company_id": str(note.company_id),
        "author_user_id": str(note.author_user_id),
        "author_role_code": note.author_role_code,
        "category": note.category,
        "target_type": note.target_type,
        "target_id": str(note.target_id) if note.target_id else None,
        "body": note.body,
        "created_at": note.created_at.isoformat(),
    }


def _build_company_applications_summary(company: Company) -> dict[str, Any]:
    """Agrège les statuts des dossiers d'une entreprise sans exposer d'adresses ni PII."""
    by_status = {status: 0 for status in CompanyApplicationStatus.values}
    rows = (
        CompanyApplication.objects.filter(company=company)
        .values("status")
        .annotate(total=Count("id"))
    )
    for row in rows:
        by_status[row["status"]] = int(row["total"])
    latest = (
        CompanyApplication.objects.filter(company=company)
        .order_by(F("submitted_at").desc(nulls_last=True), "-created_at")
        .first()
    )
    latest_payload = (
        {
            "id": str(latest.id),
            "application_type": latest.application_type,
            "status": latest.status,
            "submitted_at": latest.submitted_at.isoformat() if latest.submitted_at else None,
            "reviewed_at": latest.reviewed_at.isoformat() if latest.reviewed_at else None,
        }
        if latest is not None
        else None
    )
    return {"total": sum(by_status.values()), "by_status": by_status, "latest": latest_payload}


def _build_api_key_counts(company: Company) -> dict[str, int]:
    """Compte les clés API de l'entreprise par environnement et statut sans préfixe."""
    counts = APIKey.objects.filter(company=company).aggregate(
        total=Count("id"),
        active_sandbox=Count(
            "id",
            filter=Q(status=APIKeyStatus.ACTIVE, environment=APIKeyEnvironment.SANDBOX),
        ),
        active_live=Count(
            "id",
            filter=Q(status=APIKeyStatus.ACTIVE, environment=APIKeyEnvironment.LIVE),
        ),
        revoked=Count("id", filter=Q(status=APIKeyStatus.REVOKED)),
        expired=Count("id", filter=Q(status=APIKeyStatus.EXPIRED)),
    )
    return {key: int(val or 0) for key, val in counts.items()}


def _build_company_resources_summary(company: Company) -> dict[str, Any]:
    """Compte les ressources de l'entreprise sans exposer aucun secret ni préfixe."""
    active_memberships = Membership.objects.filter(
        company=company,
        status=MembershipStatus.ACTIVE,
    ).count()
    endpoint_counts = WebhookEndpoint.objects.for_company(company.id).not_deleted().aggregate(
        total=Count("id"),
        active_sandbox=Count(
            "id",
            filter=Q(is_active=True, environment=APIKeyEnvironment.SANDBOX),
        ),
        active_live=Count(
            "id",
            filter=Q(is_active=True, environment=APIKeyEnvironment.LIVE),
        ),
    )
    return {
        "active_memberships": active_memberships,
        "api_keys": _build_api_key_counts(company),
        "webhook_endpoints": {key: int(val or 0) for key, val in endpoint_counts.items()},
    }


def _build_company_billing_status_summary(company: Company) -> dict[str, Any]:
    """Expose le code du plan actif et les compteurs de factures sans aucun montant."""
    now_utc = timezone.now()
    assignment = get_active_company_assignment(company, now_utc)
    invoice_counts_by_status = {status: 0 for status in InvoiceStatus.values}
    rows = Invoice.objects.for_company(company.id).values("status").annotate(total=Count("id"))
    for row in rows:
        invoice_counts_by_status[row["status"]] = int(row["total"])
    overdue_count = Invoice.objects.for_company(company.id).filter(
        status__in=[InvoiceStatus.ISSUED, InvoiceStatus.PARTIALLY_PAID],
        due_at__lt=now_utc,
    ).count()
    return {
        "active_plan_code": assignment.plan.code if assignment is not None else None,
        "invoice_counts_by_status": invoice_counts_by_status,
        "overdue_invoices_count": overdue_count,
    }


def get_support_company_overview(company_id: uuid.UUID) -> dict[str, Any]:
    """Retourne la fiche entreprise consolidée pour le support interne (moindre privilège)."""
    company = get_company_or_404(company_id)
    recent_notes = list(
        InternalSupportNote.objects.for_company(company.id).order_by("-created_at")[:10]
    )
    return {
        "company": {
            "id": str(company.id),
            "name": company.name,
            "slug": company.slug,
            "country_code": company.country_code,
            "status": company.status,
            "created_at": company.created_at.isoformat(),
            "closed_at": company.closed_at.isoformat() if company.closed_at else None,
        },
        "applications": _build_company_applications_summary(company),
        "resources": _build_company_resources_summary(company),
        "billing_summary": _build_company_billing_status_summary(company),
        "recent_notes": [serialize_support_note(note) for note in recent_notes],
    }


def list_support_notes(
    company_id: uuid.UUID,
    *,
    category: str | None = None,
) -> QuerySet[InternalSupportNote]:
    """Retourne les notes support append-only d'une entreprise, filtrées par catégorie."""
    company = get_company_or_404(company_id)
    validated_category = parse_optional_enum(
        category,
        allowed=InternalSupportNoteCategory.values,
        field_name="category",
        code="INVALID_SUPPORT_NOTE_CATEGORY",
    )
    queryset = InternalSupportNote.objects.for_company(company.id)
    if validated_category is not None:
        queryset = queryset.filter(category=validated_category)
    return queryset.order_by("-created_at")


def _validate_note_body(body: str | None) -> str:
    """Valide le contenu texte obligatoire et borné d'une note support."""
    normalized_body = (body or "").strip()
    if not normalized_body:
        raise InternalAdminValidationError(
            "Le contenu de la note support est obligatoire.",
            code="SUPPORT_NOTE_BODY_REQUIRED",
        )
    if len(normalized_body) > MAX_SUPPORT_NOTE_BODY_LENGTH:
        raise InternalAdminValidationError(
            f"La note support ne doit pas dépasser {MAX_SUPPORT_NOTE_BODY_LENGTH} caractères.",
            code="SUPPORT_NOTE_BODY_TOO_LONG",
        )
    return normalized_body


def _validate_note_inputs(
    *,
    category: str | None,
    body: str | None,
    target_type: str | None,
    target_id: uuid.UUID | str | None,
) -> tuple[str, str, str, uuid.UUID | None]:
    """Valide catégorie, corps et cohérence de cible d'une note support."""
    normalized_category = (category or InternalSupportNoteCategory.GENERAL).strip()
    if normalized_category not in InternalSupportNoteCategory.values:
        raise InternalAdminValidationError(
            "Catégorie de note support invalide.",
            code="INVALID_SUPPORT_NOTE_CATEGORY",
        )
    normalized_body = _validate_note_body(body)
    normalized_target_type = (target_type or "").strip()[:64]
    parsed_target_id = (
        target_id
        if isinstance(target_id, uuid.UUID)
        else parse_optional_uuid(target_id, field_name="target_id")
    )
    if parsed_target_id is not None and not normalized_target_type:
        raise InternalAdminValidationError(
            "target_type est obligatoire lorsque target_id est renseigné.",
            code="INVALID_SUPPORT_NOTE_TARGET",
        )
    return normalized_category, normalized_body, normalized_target_type, parsed_target_id


def _record_note_creation_audit(
    *,
    note: InternalSupportNote,
    company: Company,
    actor_user: Any,
    request_id: str,
) -> None:
    """Journalise la création de note support sans recopier le texte libre dans AuditLog."""
    record_internal_admin_audit(
        action=AuditAction.INTERNAL_SUPPORT_NOTE_CREATED,
        actor_user=actor_user,
        company=company,
        target_type="internal_support_note",
        target=note,
        metadata={
            "note_id": str(note.id),
            "category": note.category,
            "target_type": note.target_type or None,
            "target_id": str(note.target_id) if note.target_id else None,
        },
        request_id=request_id,
    )


def create_support_note(
    *,
    company_id: uuid.UUID,
    actor_user: Any,
    author_role_code: str,
    category: str | None = None,
    body: str | None = None,
    target_type: str | None = "",
    target_id: uuid.UUID | str | None = None,
    request_id: str = "",
) -> InternalSupportNote:
    """Crée une note support append-only et journalise sans recopier le texte libre."""
    company = get_company_or_404(company_id)
    valid_category, valid_body, valid_target_type, valid_target_id = _validate_note_inputs(
        category=category,
        body=body,
        target_type=target_type,
        target_id=target_id,
    )
    with transaction.atomic():
        note = InternalSupportNote.objects.create(
            company=company,
            author_user_id=actor_user.id,
            author_role_code=(author_role_code or "")[:64],
            category=valid_category,
            target_type=valid_target_type,
            target_id=valid_target_id,
            body=valid_body,
        )
        _record_note_creation_audit(
            note=note,
            company=company,
            actor_user=actor_user,
            request_id=request_id,
        )
    logger.info("Note support créée company_id=%s note_id=%s", company.id, note.id)
    return note
