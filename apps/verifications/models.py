"""Modèles Verification et VerificationDocument cloisonnés par (company, environment)."""

import uuid

from django.db import models
from django.db.models import F, Q
from django.db.models.functions import Upper
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment


class VerificationMode(models.TextChoices):
    """Modes de traitement pris en charge dans le MVP (Cahier des charges v2.2 §2.2)."""

    EXTRACTION = "extraction", "Extraction"
    VERIFICATION = "verification", "Verification"


class VerificationDocumentType(models.TextChoices):
    """Types de pièces d'identité pris en charge (MVP : national_id)."""

    NATIONAL_ID = "national_id", "National ID"


class VerificationStatus(models.TextChoices):
    """États techniques du cycle de vie, distincts des résultats de comparaison."""

    PENDING = "pending", "Pending"
    PROCESSING = "processing", "Processing"
    COMPLETED = "completed", "Completed"
    FAILED = "failed", "Failed"


class VerificationComparisonResult(models.TextChoices):
    """Verdict global de comparaison textuelle (distinct du statut technique)."""

    MATCH = "match", "Match"
    MISMATCH = "mismatch", "Mismatch"
    INCONCLUSIVE = "inconclusive", "Inconclusive"


class VerificationDocumentSide(models.TextChoices):
    """Faces de document autorisées pour les CNI du MVP (biométrie/selfie exclus)."""

    FRONT = "front", "Front"
    BACK = "back", "Back"


ALLOWED_DOCUMENT_MIME_TYPES: tuple[str, ...] = (
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/heic",
    "image/heif",
)


class VerificationQuerySet(models.QuerySet["Verification"]):
    """QuerySet tenant-aware imposant une isolation stricte par (company, environment)."""

    def for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
    ) -> "VerificationQuerySet":
        """Filtre strictement les vérifications sur un périmètre (company, environment)."""
        return self.filter(company_id=company_id, environment=environment)

    def get_for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
        verification_id: uuid.UUID,
    ) -> "Verification":
        """Récupère une Verification strictement dans son périmètre (company, environment)."""
        return self.for_tenant(company_id, environment).get(pk=verification_id)


class VerificationDocumentQuerySet(models.QuerySet["VerificationDocument"]):
    """QuerySet tenant-aware imposant une isolation (company, environment) sur les documents."""

    def for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
    ) -> "VerificationDocumentQuerySet":
        """Filtre les documents de vérification selon le (company, environment) parent."""
        return self.filter(
            verification__company_id=company_id,
            verification__environment=environment,
        )


class Verification(models.Model):
    """Dossier de vérification documentaire B2B cloisonné par (company, environment)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # PROTECT empêche de supprimer une Company tant que des dossiers KYC existent.
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="verifications",
    )
    environment = models.CharField(max_length=16, choices=APIKeyEnvironment.choices)
    # UUID simple sans FK bloquante afin que la rotation des clés API ne cascade jamais ici.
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
    # Données déclarées chiffrées par clé Fernet versionnée ; effacées dès completed/failed.
    declared_data_encrypted = models.TextField(blank=True, default="")
    declared_data_key_version = models.PositiveSmallIntegerField(null=True, blank=True)
    # Verdict global et verdicts par champ non sensibles (jamais les valeurs extraites).
    comparison_result = models.CharField(
        max_length=16,
        choices=VerificationComparisonResult.choices,
        blank=True,
        default="",
    )
    field_verdicts = models.JSONField(default=dict, blank=True)
    # Métadonnées moteur en liste blanche stricte (zéro PII).
    engine_metadata = models.JSONField(default=dict, blank=True)
    processing_started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    failed_at = models.DateTimeField(null=True, blank=True)
    # Code d'erreur technique sans PII exposé uniquement lorsque status='failed'.
    error_code = models.CharField(max_length=64, blank=True, default="")
    # Compteur unique cumulé de prises en charge (retries Celery + rattrapages Beat).
    processing_attempts = models.PositiveSmallIntegerField(default=0)
    documents_purged_at = models.DateTimeField(null=True, blank=True)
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
            models.Index(fields=("status", "created_at"), name="idx_verif_status_created"),
            models.Index(
                fields=("status", "processing_started_at"),
                name="idx_verif_status_started",
            ),
            models.Index(
                fields=("expires_at", "documents_purged_at"),
                name="idx_verif_expires_purged",
            ),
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
            models.CheckConstraint(
                condition=(
                    ~Q(status=VerificationStatus.PENDING)
                    | (Q(completed_at__isnull=True) & Q(failed_at__isnull=True) & Q(error_code=""))
                ),
                name="ck_verif_state_pending",
            ),
            models.CheckConstraint(
                condition=(
                    ~Q(status=VerificationStatus.PROCESSING)
                    | (
                        Q(processing_started_at__isnull=False)
                        & Q(completed_at__isnull=True)
                        & Q(failed_at__isnull=True)
                        & Q(error_code="")
                    )
                ),
                name="ck_verif_state_processing",
            ),
            models.CheckConstraint(
                condition=(
                    ~Q(status=VerificationStatus.COMPLETED)
                    | (
                        Q(completed_at__isnull=False)
                        & Q(failed_at__isnull=True)
                        & Q(error_code="")
                    )
                ),
                name="ck_verif_state_completed",
            ),
            models.CheckConstraint(
                condition=(
                    ~Q(status=VerificationStatus.FAILED)
                    | (
                        Q(failed_at__isnull=False)
                        & Q(completed_at__isnull=True)
                        & ~Q(error_code="")
                    )
                ),
                name="ck_verif_state_failed",
            ),
            models.CheckConstraint(
                condition=(
                    Q(comparison_result="")
                    | Q(comparison_result__in=VerificationComparisonResult.values)
                ),
                name="ck_verif_comp_result_valid",
            ),
            models.CheckConstraint(
                condition=(
                    Q(comparison_result="")
                    | (
                        Q(status=VerificationStatus.COMPLETED)
                        & Q(mode=VerificationMode.VERIFICATION)
                    )
                ),
                name="ck_verif_comp_only_completed",
            ),
            models.CheckConstraint(
                condition=(
                    (Q(declared_data_encrypted="") & Q(declared_data_key_version__isnull=True))
                    | (~Q(declared_data_encrypted="") & Q(declared_data_key_version__gte=1))
                ),
                name="ck_verif_decl_key_ver_sync",
            ),
            models.CheckConstraint(
                condition=(
                    ~Q(status__in=[VerificationStatus.COMPLETED, VerificationStatus.FAILED])
                    | (Q(declared_data_encrypted="") & Q(declared_data_key_version__isnull=True))
                ),
                name="ck_verif_decl_erased_terminal",
            ),
        ]

    def __str__(self) -> str:
        return f"Verification(id={self.id}, env={self.environment}, status={self.status})"


class VerificationDocument(models.Model):
    """Métadonnées d'une image de pièce d'identité stockée dans le volume privé."""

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
