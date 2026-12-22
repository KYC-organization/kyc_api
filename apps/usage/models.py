"""Modèle UsageRecord immuable, idempotent et cloisonné par (company, environment)."""

import uuid
from typing import Any

from django.db import models
from django.db.models import Q
from django.db.models.functions import Upper
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.usage.exceptions import UsageRecordImmutabilityError
from apps.verifications.models import (
    VerificationComparisonResult,
    VerificationDocumentType,
)


class UsageOperationType(models.TextChoices):
    """Opérations unitaires comptabilisées en consommation (MVP : extraction et vérification)."""

    DOCUMENT_EXTRACTION = "document_extraction", "Document extraction"
    DOCUMENT_VERIFICATION = "document_verification", "Document verification"


class UsageVerificationStatus(models.TextChoices):
    """Statuts terminaux de vérification enregistrés sur un UsageRecord."""

    COMPLETED = "completed", "Completed"
    FAILED = "failed", "Failed"


class UsageBillingStatus(models.TextChoices):
    """Statut neutre de comptabilisation (aucun prix, aucune devise, aucune taxe)."""

    COUNTED = "counted", "Counted"
    NOT_COUNTED = "not_counted", "Not counted"
    PENDING_RULE = "pending_rule", "Pending rule"


class UsageRecordQuerySet(models.QuerySet["UsageRecord"]):
    """QuerySet tenant-aware en ajout seul interdisant update() et delete()."""

    def for_company(self, company_id: uuid.UUID) -> "UsageRecordQuerySet":
        """Filtre strictement les enregistrements de consommation sur une entreprise."""
        return self.filter(company_id=company_id)

    def for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
    ) -> "UsageRecordQuerySet":
        """Filtre strictement les enregistrements sur le couple (company, environment)."""
        return self.filter(company_id=company_id, environment=environment)

    def update(self, **kwargs: Any) -> int:
        """Refuse toute mise à jour en masse sur la table immuable UsageRecord."""
        raise UsageRecordImmutabilityError(
            "La mise à jour en masse des enregistrements de consommation est interdite."
        )

    def bulk_update(self, objs: Any, fields: Any, batch_size: int | None = None) -> int:
        """Refuse bulk_update sur la table immuable UsageRecord."""
        raise UsageRecordImmutabilityError(
            "La mise à jour en lot (bulk_update) des enregistrements de consommation est interdite."
        )

    def bulk_create(self, objs: Any, *args: Any, **kwargs: Any) -> list["UsageRecord"]:
        """Autorise uniquement l'insertion pure ; interdit update_conflicts (upsert)."""
        if kwargs.get("update_conflicts"):
            raise UsageRecordImmutabilityError(
                "bulk_create avec update_conflicts est interdit sur UsageRecord."
            )
        return super().bulk_create(objs, *args, **kwargs)

    def delete(self) -> tuple[int, dict[str, int]]:
        """Refuse toute suppression en masse sur la table immuable UsageRecord."""
        raise UsageRecordImmutabilityError(
            "La suppression des enregistrements de consommation est interdite."
        )


class UsageRecord(models.Model):
    """Enregistrement immuable et idempotent d'une unité de consommation (zéro PII, zéro prix)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # PROTECT interdit toute suppression en cascade d'une entreprise portant de la consommation.
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="usage_records",
    )
    environment = models.CharField(max_length=16, choices=APIKeyEnvironment.choices)
    # UUID bruts sans FK en cascade : préservent l'historique immuable de consommation.
    verification_id = models.UUIDField()
    api_key_id = models.UUIDField()
    idempotency_key = models.CharField(max_length=128)
    operation_type = models.CharField(max_length=32, choices=UsageOperationType.choices)
    document_type = models.CharField(
        max_length=32,
        choices=VerificationDocumentType.choices,
        default=VerificationDocumentType.NATIONAL_ID,
    )
    country = models.CharField(max_length=2, default="TG")
    verification_status = models.CharField(
        max_length=16,
        choices=UsageVerificationStatus.choices,
    )
    comparison_result = models.CharField(
        max_length=16,
        choices=VerificationComparisonResult.choices,
        blank=True,
        default="",
    )
    error_code = models.CharField(max_length=64, blank=True, default="")
    is_simulated = models.BooleanField(default=False)
    units = models.PositiveIntegerField(default=1)
    billing_status = models.CharField(
        max_length=16,
        choices=UsageBillingStatus.choices,
    )
    # Horodatage UTC de la transition terminale de la vérification.
    occurred_at = models.DateTimeField()
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    objects = UsageRecordQuerySet.as_manager()

    class Meta:
        ordering = ("-occurred_at", "-created_at")
        indexes = [
            models.Index(
                fields=("company", "environment", "occurred_at"),
                name="idx_usage_tenant_occurred",
            ),
            models.Index(
                fields=("company", "occurred_at"),
                name="idx_usage_company_occurred",
            ),
            models.Index(
                fields=("company", "environment", "billing_status", "occurred_at"),
                name="idx_usage_tenant_billing",
            ),
            models.Index(
                fields=("company", "environment", "verification_status", "occurred_at"),
                name="idx_usage_tenant_status",
            ),
            models.Index(
                fields=("company", "environment", "operation_type", "occurred_at"),
                name="idx_usage_tenant_op",
            ),
            models.Index(
                fields=("company", "environment", "api_key_id", "occurred_at"),
                name="idx_usage_tenant_apikey",
            ),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=("idempotency_key",),
                name="uq_usage_record_idempotency_key",
            ),
            models.UniqueConstraint(
                fields=("verification_id",),
                name="uq_usage_record_verification_id",
            ),
            models.CheckConstraint(
                condition=Q(environment__in=APIKeyEnvironment.values),
                name="ck_usage_env_valid",
            ),
            models.CheckConstraint(
                condition=Q(operation_type__in=UsageOperationType.values),
                name="ck_usage_operation_valid",
            ),
            models.CheckConstraint(
                condition=Q(document_type__in=VerificationDocumentType.values),
                name="ck_usage_doc_type_valid",
            ),
            models.CheckConstraint(
                condition=Q(verification_status__in=UsageVerificationStatus.values),
                name="ck_usage_verif_status_valid",
            ),
            models.CheckConstraint(
                condition=Q(billing_status__in=UsageBillingStatus.values),
                name="ck_usage_billing_status_valid",
            ),
            models.CheckConstraint(
                condition=Q(units__gte=1),
                name="ck_usage_units_positive",
            ),
            models.CheckConstraint(
                condition=~Q(idempotency_key=""),
                name="ck_usage_idempotency_non_empty",
            ),
            models.CheckConstraint(
                condition=Q(country=Upper("country")) & ~Q(country=""),
                name="ck_usage_country_upper",
            ),
            models.CheckConstraint(
                condition=(
                    Q(comparison_result="")
                    | Q(comparison_result__in=VerificationComparisonResult.values)
                ),
                name="ck_usage_comp_result_valid",
            ),
            models.CheckConstraint(
                condition=(
                    Q(verification_status=UsageVerificationStatus.COMPLETED, error_code="")
                    | Q(
                        verification_status=UsageVerificationStatus.FAILED,
                        comparison_result="",
                    )
                ),
                name="ck_usage_terminal_consistency",
            ),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Autorise uniquement l'insertion initiale ; toute modification ultérieure échoue."""
        if not self._state.adding or kwargs.get("force_update") or kwargs.get("update_fields"):
            raise UsageRecordImmutabilityError(
                "La modification d'un enregistrement de consommation existant est interdite."
            )
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> tuple[int, dict[str, int]]:
        """Interdit toute suppression d'un enregistrement de consommation."""
        raise UsageRecordImmutabilityError(
            "La suppression d'un enregistrement de consommation est interdite."
        )

    def __str__(self) -> str:
        return (
            f"UsageRecord<{self.id}> ({self.environment}, {self.operation_type}, "
            f"{self.verification_status}, {self.billing_status})"
        )
