"""Modèles des clés API B2B, du catalogue de scopes et de leurs affectations."""

import uuid
from datetime import timedelta

from django.conf import settings
from django.db import models
from django.db.models import DateTimeField, ExpressionWrapper, F, Q
from django.utils import timezone

SANDBOX_MAX_TTL_DAYS = 90
LIVE_MAX_TTL_DAYS = 365


class APIKeyEnvironment(models.TextChoices):
    """Environnements d'exécution des clés API B2B."""

    SANDBOX = "sandbox", "Sandbox"
    LIVE = "live", "Live"


class APIKeyStatus(models.TextChoices):
    """États du cycle de vie d'une clé API B2B."""

    ACTIVE = "active", "Active"
    REVOKED = "revoked", "Revoked"
    EXPIRED = "expired", "Expired"


class APIKey(models.Model):
    """Clé API B2B hachée liée à une seule Company et à un environnement d'exécution."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.CASCADE,
        related_name="api_keys",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_api_keys",
    )
    rotated_from = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="rotations",
    )
    name = models.CharField(max_length=120)
    environment = models.CharField(max_length=16, choices=APIKeyEnvironment.choices)
    prefix = models.CharField(max_length=32)
    key_hash = models.CharField(max_length=64)
    pepper_version = models.PositiveSmallIntegerField(default=1)
    default_ttl_days = models.PositiveSmallIntegerField()
    expires_at = models.DateTimeField(null=False)
    status = models.CharField(
        max_length=16,
        choices=APIKeyStatus.choices,
        default=APIKeyStatus.ACTIVE,
    )
    last_used_at = models.DateTimeField(null=True, blank=True)
    last_used_ip = models.GenericIPAddressField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="revoked_api_keys",
    )
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=("company", "status"), name="idx_apikey_company_status"),
            models.Index(fields=("status", "expires_at"), name="idx_apikey_status_expires_at"),
        ]
        constraints = [
            models.UniqueConstraint(fields=("prefix",), name="uq_api_key_prefix"),
            models.UniqueConstraint(fields=("key_hash",), name="uq_api_key_hash"),
            models.CheckConstraint(
                condition=Q(
                    environment__in=[
                        APIKeyEnvironment.SANDBOX,
                        APIKeyEnvironment.LIVE,
                    ]
                ),
                name="ck_api_key_environment_valid",
            ),
            models.CheckConstraint(
                condition=Q(
                    status__in=[
                        APIKeyStatus.ACTIVE,
                        APIKeyStatus.REVOKED,
                        APIKeyStatus.EXPIRED,
                    ]
                ),
                name="ck_api_key_status_valid",
            ),
            models.CheckConstraint(
                condition=Q(expires_at__gt=F("created_at")),
                name="ck_api_key_expires_after_created",
            ),
            models.CheckConstraint(
                condition=(
                    Q(
                        environment=APIKeyEnvironment.SANDBOX,
                        expires_at__lte=ExpressionWrapper(
                            F("created_at") + timedelta(days=SANDBOX_MAX_TTL_DAYS),
                            output_field=DateTimeField(),
                        ),
                    )
                    | Q(
                        environment=APIKeyEnvironment.LIVE,
                        expires_at__lte=ExpressionWrapper(
                            F("created_at") + timedelta(days=LIVE_MAX_TTL_DAYS),
                            output_field=DateTimeField(),
                        ),
                    )
                ),
                name="ck_api_key_max_lifetime_from_created",
            ),
            models.CheckConstraint(
                condition=(
                    Q(
                        environment=APIKeyEnvironment.SANDBOX,
                        default_ttl_days__gte=1,
                        default_ttl_days__lte=SANDBOX_MAX_TTL_DAYS,
                    )
                    | Q(
                        environment=APIKeyEnvironment.LIVE,
                        default_ttl_days__gte=1,
                        default_ttl_days__lte=LIVE_MAX_TTL_DAYS,
                    )
                ),
                name="ck_api_key_default_ttl_by_environment",
            ),
            models.CheckConstraint(
                condition=(
                    Q(status=APIKeyStatus.REVOKED, revoked_at__isnull=False)
                    | (
                        ~Q(status=APIKeyStatus.REVOKED)
                        & Q(revoked_at__isnull=True, revoked_by__isnull=True)
                    )
                ),
                name="ck_api_key_revocation_consistency",
            ),
            models.CheckConstraint(
                condition=Q(pepper_version__gte=1),
                name="ck_api_key_pepper_version_positive",
            ),
        ]

    def __str__(self) -> str:
        return f"APIKey(prefix={self.prefix}, environment={self.environment}, status={self.status})"


class APIKeyScope(models.Model):
    """Scope API B2B canonique indépendant des PlatformPermissions du tableau de bord."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code = models.CharField(max_length=128, unique=True)
    description = models.TextField(blank=True, default="")
    is_active = models.BooleanField(default=True)

    def __str__(self) -> str:
        return self.code


class APIKeyScopeAssignment(models.Model):
    """Association accordant un APIKeyScope à une APIKey."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    api_key = models.ForeignKey(
        APIKey,
        on_delete=models.CASCADE,
        related_name="scope_assignments",
    )
    scope = models.ForeignKey(
        APIKeyScope,
        on_delete=models.PROTECT,
        related_name="key_assignments",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=("api_key", "scope"),
                name="uq_api_key_scope",
            ),
        ]

    def __str__(self) -> str:
        return f"APIKeyScopeAssignment(api_key_id={self.api_key_id}, scope_id={self.scope_id})"
