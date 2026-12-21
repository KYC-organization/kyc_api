"""Verification and VerificationDocument models with mandatory (company, environment) scoping."""

import uuid

from django.db import models
from django.db.models import F, Q
from django.db.models.functions import Upper
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment


class VerificationMode(models.TextChoices):
    """Supported MVP processing modes (Cahier des charges v2.2 §2.2)."""

    EXTRACTION = "extraction", "Extraction"
    VERIFICATION = "verification", "Verification"


class VerificationDocumentType(models.TextChoices):
    """Supported identity document types (MVP: national_id)."""

    NATIONAL_ID = "national_id", "National ID"


class VerificationStatus(models.TextChoices):
    """Technical lifecycle states strictly distinct from field comparison outcomes."""

    PENDING = "pending", "Pending"
    PROCESSING = "processing", "Processing"
    COMPLETED = "completed", "Completed"
    FAILED = "failed", "Failed"


class VerificationDocumentSide(models.TextChoices):
    """Allowed document sides for MVP identity cards (biometrics/selfie excluded)."""

    FRONT = "front", "Front"
    BACK = "back", "Back"


ALLOWED_DOCUMENT_MIME_TYPES: tuple[str, ...] = (
    "image/jpeg",
    "image/png",
    "image/webp",
)


class VerificationQuerySet(models.QuerySet["Verification"]):
    """Tenant-aware QuerySet enforcing strict (company, environment) isolation."""

    def for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
    ) -> "VerificationQuerySet":
        """Filter verifications strictly to a single (company, environment) boundary."""
        return self.filter(company_id=company_id, environment=environment)

    def get_for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
        verification_id: uuid.UUID,
    ) -> "Verification":
        """Fetch a single Verification strictly inside its (company, environment) boundary."""
        return self.for_tenant(company_id, environment).get(pk=verification_id)


class VerificationDocumentQuerySet(models.QuerySet["VerificationDocument"]):
    """Tenant-aware QuerySet enforcing strict (company, environment) isolation on documents."""

    def for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
    ) -> "VerificationDocumentQuerySet":
        """Filter verification documents strictly by parent (company, environment)."""
        return self.filter(
            verification__company_id=company_id,
            verification__environment=environment,
        )


class Verification(models.Model):
    """B2B document verification dossier partitioned by (company, environment)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # PROTECT prevents deleting a Company while personal KYC verification records exist.
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="verifications",
    )
    environment = models.CharField(max_length=16, choices=APIKeyEnvironment.choices)
    # Plain UUID without blocking FK so API key cleanup/rotation never cascades here.
    api_key_id = models.UUIDField()
    mode = models.CharField(max_length=16, choices=VerificationMode.choices)
    document_type = models.CharField(
        max_length=32,
        choices=VerificationDocumentType.choices,
        default=VerificationDocumentType.NATIONAL_ID,
    )
    country = models.CharField(max_length=2, default="TG")
    external_reference = models.CharField(max_length=128, blank=True, default="")
    status = models.CharField(
        max_length=16,
        choices=VerificationStatus.choices,
        default=VerificationStatus.PENDING,
    )
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)
    expires_at = models.DateTimeField()

    objects = VerificationQuerySet.as_manager()

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(
                fields=("company", "environment", "created_at"),
                name="idx_verif_co_env_created",
            ),
            models.Index(
                fields=("company", "environment", "status"),
                name="idx_verif_co_env_status",
            ),
            models.Index(
                fields=("company", "environment", "external_reference"),
                name="idx_verif_co_env_extref",
            ),
            models.Index(fields=("expires_at",), name="idx_verif_expires_at"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(environment__in=APIKeyEnvironment.values),
                name="ck_verif_env_valid",
            ),
            models.CheckConstraint(
                condition=Q(mode__in=VerificationMode.values),
                name="ck_verif_mode_valid",
            ),
            models.CheckConstraint(
                condition=Q(document_type__in=VerificationDocumentType.values),
                name="ck_verif_doc_type_valid",
            ),
            models.CheckConstraint(
                condition=Q(status__in=VerificationStatus.values),
                name="ck_verif_status_valid",
            ),
            models.CheckConstraint(
                condition=Q(country=Upper("country")) & Q(country__regex=r"^[A-Z]{2}$"),
                name="ck_verif_country_upper",
            ),
            models.CheckConstraint(
                condition=Q(expires_at__gt=F("created_at")),
                name="ck_verif_expires_after_created",
            ),
        ]

    def __str__(self) -> str:
        return f"Verification(id={self.id}, env={self.environment}, status={self.status})"


class VerificationDocument(models.Model):
    """Metadata for an identity document image stored on the private storage volume."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    verification = models.ForeignKey(
        Verification,
        on_delete=models.CASCADE,
        related_name="documents",
    )
    document_side = models.CharField(
        max_length=16,
        choices=VerificationDocumentSide.choices,
    )
    storage_key = models.CharField(max_length=255, unique=True)
    content_type = models.CharField(max_length=64)
    size_bytes = models.PositiveBigIntegerField()
    sha256 = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)

    objects = VerificationDocumentQuerySet.as_manager()

    class Meta:
        ordering = ("created_at",)
        indexes = [
            models.Index(
                fields=("verification", "created_at"),
                name="idx_verif_doc_verif_created",
            ),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=("verification", "document_side"),
                name="uq_verif_doc_verif_side",
            ),
            models.CheckConstraint(
                condition=Q(document_side__in=VerificationDocumentSide.values),
                name="ck_verif_doc_side_valid",
            ),
            models.CheckConstraint(
                condition=Q(size_bytes__gt=0),
                name="ck_verif_doc_size_pos",
            ),
            models.CheckConstraint(
                condition=Q(sha256__regex=r"^[0-9a-f]{64}$"),
                name="ck_verif_doc_sha256_hex",
            ),
            models.CheckConstraint(
                condition=Q(content_type__in=ALLOWED_DOCUMENT_MIME_TYPES),
                name="ck_verif_doc_mime_valid",
            ),
        ]

    def __str__(self) -> str:
        return f"VerificationDocument(id={self.id}, side={self.document_side})"
