"""Modèles WebhookEndpoint et WebhookDelivery cloisonnés par (company, environment)."""

import uuid

from django.db import models
from django.db.models import Q
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment


class WebhookEventType(models.TextChoices):
    """Types d'événements webhook émis par la plateforme SikaID."""

    VERIFICATION_COMPLETED = "verification.completed", "Verification completed"
    VERIFICATION_FAILED = "verification.failed", "Verification failed"


SUPPORTED_WEBHOOK_EVENT_TYPES: frozenset[str] = frozenset(WebhookEventType.values)


class WebhookDeliveryStatus(models.TextChoices):
    """États techniques du cycle de vie d'une livraison webhook."""

    PENDING = "pending", "Pending"
    DELIVERING = "delivering", "Delivering"
    SUCCEEDED = "succeeded", "Succeeded"
    FAILED = "failed", "Failed"


class WebhookEndpointQuerySet(models.QuerySet["WebhookEndpoint"]):
    """QuerySet tenant-aware imposant le cloisonnement par entreprise et environnement."""

    def for_company(self, company_id: uuid.UUID) -> "WebhookEndpointQuerySet":
        """Filtre strictement les endpoints sur une entreprise donnée."""
        return self.filter(company_id=company_id)

    def for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
    ) -> "WebhookEndpointQuerySet":
        """Filtre strictement les endpoints sur le couple (company, environment)."""
        return self.filter(company_id=company_id, environment=environment)

    def not_deleted(self) -> "WebhookEndpointQuerySet":
        """Exclut les endpoints supprimés logiquement (soft-delete)."""
        return self.filter(deleted_at__isnull=True)

    def active(self) -> "WebhookEndpointQuerySet":
        """Retourne uniquement les endpoints actifs et non supprimés."""
        return self.filter(is_active=True, deleted_at__isnull=True)


class WebhookDeliveryQuerySet(models.QuerySet["WebhookDelivery"]):
    """QuerySet tenant-aware garantissant l'isolation stricte de l'historique des livraisons."""

    def for_company(self, company_id: uuid.UUID) -> "WebhookDeliveryQuerySet":
        """Filtre strictement l'historique des livraisons sur une entreprise."""
        return self.filter(company_id=company_id)

    def for_tenant(
        self,
        company_id: uuid.UUID,
        environment: str,
    ) -> "WebhookDeliveryQuerySet":
        """Filtre strictement l'historique des livraisons sur (company, environment)."""
        return self.filter(company_id=company_id, environment=environment)


class WebhookEndpoint(models.Model):
    """Destination webhook configurée par une entreprise avec secret HMAC chiffré."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="webhook_endpoints",
    )
    environment = models.CharField(max_length=16, choices=APIKeyEnvironment.choices)
    url = models.URLField(max_length=512)
    description = models.CharField(max_length=255, blank=True, default="")
    # Liste blanche d'événements abonnés (ex. ["verification.completed", "verification.failed"]).
    subscribed_events = models.JSONField(default=list)
    # Secret HMAC chiffré via Fernet versionné (jamais stocké en clair en base).
    secret_encrypted = models.TextField()
    secret_key_version = models.PositiveSmallIntegerField()
    # Préfixe sûr affiché dans le dashboard pour identifier la génération du secret.
    secret_prefix = models.CharField(max_length=24)
    is_active = models.BooleanField(default=True)
    # Suppression logique : conserve l'historique des livraisons consultable.
    deleted_at = models.DateTimeField(null=True, blank=True)
    created_by_user_id = models.UUIDField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    objects = WebhookEndpointQuerySet.as_manager()

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(
                fields=("company", "environment", "is_active"),
                name="idx_wh_ep_tenant_active",
            ),
            models.Index(
                fields=("company", "-created_at"),
                name="idx_wh_ep_company_created",
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(environment__in=APIKeyEnvironment.values),
                name="ck_wh_ep_env_valid",
            ),
            models.CheckConstraint(
                condition=~Q(secret_encrypted="") & Q(secret_key_version__gte=1),
                name="ck_wh_ep_secret_present",
            ),
            models.CheckConstraint(
                condition=Q(deleted_at__isnull=True) | Q(is_active=False),
                name="ck_wh_ep_deleted_inactive",
            ),
        ]

    def __str__(self) -> str:
        return f"WebhookEndpoint<{self.id}> ({self.environment})"


class WebhookDelivery(models.Model):
    """Historique idempotent d'une livraison webhook (sans PII ni corps de réponse client)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="webhook_deliveries",
    )
    # PROTECT combiné au soft-delete de WebhookEndpoint préserve toujours l'historique.
    endpoint = models.ForeignKey(
        WebhookEndpoint,
        on_delete=models.PROTECT,
        related_name="deliveries",
    )
    environment = models.CharField(max_length=16, choices=APIKeyEnvironment.choices)
    event_id = models.UUIDField()
    event_type = models.CharField(max_length=64, choices=WebhookEventType.choices)
    verification_id = models.UUIDField(null=True, blank=True)
    # Charge utile JSON strictement non-PII envoyée au client.
    payload = models.JSONField(default=dict)
    status = models.CharField(
        max_length=16,
        choices=WebhookDeliveryStatus.choices,
        default=WebhookDeliveryStatus.PENDING,
    )
    attempt_count = models.PositiveSmallIntegerField(default=0)
    max_attempts = models.PositiveSmallIntegerField(default=5)
    next_retry_at = models.DateTimeField(null=True, blank=True)
    delivering_started_at = models.DateTimeField(null=True, blank=True)
    # Aucun corps de réponse client n'est stocké : uniquement code HTTP, code d'erreur et durée.
    last_http_status = models.PositiveSmallIntegerField(null=True, blank=True)
    last_error_code = models.CharField(max_length=64, blank=True, default="")
    last_duration_ms = models.PositiveIntegerField(null=True, blank=True)
    delivered_at = models.DateTimeField(null=True, blank=True)
    failed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    objects = WebhookDeliveryQuerySet.as_manager()

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(
                fields=("company", "environment", "-created_at"),
                name="idx_wh_deliv_tenant_crt",
            ),
            models.Index(
                fields=("endpoint", "-created_at"),
                name="idx_wh_deliv_ep_crt",
            ),
            models.Index(
                fields=("status", "next_retry_at"),
                name="idx_wh_deliv_status_rt",
            ),
            models.Index(
                fields=("verification_id",),
                name="idx_wh_deliv_verif",
            ),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=("endpoint", "event_id"),
                name="uq_wh_deliv_ep_event",
            ),
            models.CheckConstraint(
                condition=Q(environment__in=APIKeyEnvironment.values),
                name="ck_wh_deliv_env_valid",
            ),
            models.CheckConstraint(
                condition=Q(event_type__in=WebhookEventType.values),
                name="ck_wh_deliv_event_valid",
            ),
            models.CheckConstraint(
                condition=Q(status__in=WebhookDeliveryStatus.values),
                name="ck_wh_deliv_status_valid",
            ),
            models.CheckConstraint(
                condition=Q(max_attempts__gte=1),
                name="ck_wh_deliv_max_att_pos",
            ),
            models.CheckConstraint(
                condition=Q(last_http_status__isnull=True)
                | Q(last_http_status__gte=100, last_http_status__lte=599),
                name="ck_wh_deliv_http_range",
            ),
            models.CheckConstraint(
                condition=~Q(status=WebhookDeliveryStatus.SUCCEEDED)
                | (
                    Q(delivered_at__isnull=False)
                    & Q(failed_at__isnull=True)
                    & Q(next_retry_at__isnull=True)
                ),
                name="ck_wh_deliv_state_ok",
            ),
            models.CheckConstraint(
                condition=~Q(status=WebhookDeliveryStatus.FAILED)
                | (
                    Q(failed_at__isnull=False)
                    & Q(delivered_at__isnull=True)
                    & Q(next_retry_at__isnull=True)
                ),
                name="ck_wh_deliv_state_fail",
            ),
        ]

    def __str__(self) -> str:
        return f"WebhookDelivery<{self.id}> ({self.event_type}:{self.status})"
