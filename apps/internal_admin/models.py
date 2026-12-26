"""Modèles de l'administration interne SikaID (notes support internes en ajout seul)."""

import uuid
from typing import Any

from django.db import models
from django.db.models import Q
from django.utils import timezone

from apps.internal_admin.exceptions import InternalAdminImmutabilityError


class InternalSupportNoteCategory(models.TextChoices):
    """Catégories autorisées pour les notes support internes non visibles du client."""

    GENERAL = "general", "General"
    ONBOARDING = "onboarding", "Onboarding"
    VERIFICATION = "verification", "Verification"
    WEBHOOK = "webhook", "Webhook"
    BILLING = "billing", "Billing"
    INCIDENT = "incident", "Incident"


class AppendOnlyInternalSupportNoteQuerySet(models.QuerySet["InternalSupportNote"]):
    """QuerySet interdisant update(), bulk_update(), update_conflicts et delete()."""

    def for_company(self, company_id: uuid.UUID) -> "AppendOnlyInternalSupportNoteQuerySet":
        """Filtre strictement les notes support d'une entreprise donnée."""
        return self.filter(company_id=company_id)

    def update(self, **kwargs: Any) -> int:
        """Refuse toute mise à jour en masse sur la table append-only des notes support."""
        raise InternalAdminImmutabilityError(
            "La mise à jour en masse est interdite sur les notes support internes."
        )

    def bulk_update(self, objs: Any, fields: Any, batch_size: int | None = None) -> int:
        """Refuse bulk_update sur les notes support internes."""
        raise InternalAdminImmutabilityError(
            "La mise à jour en lot (bulk_update) est interdite sur les notes support internes."
        )

    def bulk_create(self, objs: Any, *args: Any, **kwargs: Any) -> list["InternalSupportNote"]:
        """Interdit update_conflicts (upsert) afin de préserver l'ajout seul."""
        if kwargs.get("update_conflicts"):
            raise InternalAdminImmutabilityError(
                "bulk_create avec update_conflicts est interdit sur les notes support internes."
            )
        return super().bulk_create(objs, *args, **kwargs)

    def delete(self) -> tuple[int, dict[str, int]]:
        """Refuse toute suppression en masse sur les notes support internes."""
        raise InternalAdminImmutabilityError(
            "La suppression physique des notes support internes est interdite."
        )


class InternalSupportNote(models.Model):
    """Note support interne immuable en ajout seul, strictement invisible du tenant."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="internal_support_notes",
    )
    author_user_id = models.UUIDField()
    author_role_code = models.CharField(max_length=64, blank=True, default="")
    category = models.CharField(
        max_length=32,
        choices=InternalSupportNoteCategory.choices,
        default=InternalSupportNoteCategory.GENERAL,
    )
    target_type = models.CharField(max_length=64, blank=True, default="")
    target_id = models.UUIDField(null=True, blank=True)
    body = models.TextField()
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    objects = AppendOnlyInternalSupportNoteQuerySet.as_manager()

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(
                fields=("company", "created_at"),
                name="idx_int_note_company_created",
            ),
            models.Index(
                fields=("author_user_id", "created_at"),
                name="idx_int_note_author_created",
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(category__in=InternalSupportNoteCategory.values),
                name="ck_int_note_category_valid",
            ),
            models.CheckConstraint(
                condition=~Q(body=""),
                name="ck_int_note_body_nonempty",
            ),
            models.CheckConstraint(
                condition=Q(target_id__isnull=True) | ~Q(target_type=""),
                name="ck_int_note_target_consistency",
            ),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Autorise uniquement l'insertion initiale d'une note support interne."""
        if not self._state.adding or kwargs.get("force_update") or kwargs.get("update_fields"):
            raise InternalAdminImmutabilityError(
                "La modification d'une note support interne existante est interdite."
            )
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> tuple[int, dict[str, int]]:
        """Interdit toute suppression d'une note support interne."""
        raise InternalAdminImmutabilityError(
            "La suppression d'une note support interne est interdite."
        )

    def __str__(self) -> str:
        return f"InternalSupportNote({self.company_id}, {self.category})"
