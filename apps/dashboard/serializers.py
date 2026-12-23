"""Serializers DRF typés (OpenAPI) du Dashboard client (zéro PII, zéro prix)."""

from typing import Any

from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from apps.audit_logs.models import AuditActorType, AuditOutcome
from apps.dashboard.services.activity import (
    TENANT_VISIBLE_AUDIT_ACTIONS,
    sanitize_activity_metadata,
)
from apps.usage.serializers import UsageSummaryResponseSerializer
from apps.verifications.serializers import (
    VerificationDetailSerializer,
)

_TENANT_ACTIVITY_ACTION_CHOICES = sorted(
    (action, action) for action in TENANT_VISIBLE_AUDIT_ACTIONS
)


class DashboardErrorResponseSerializer(serializers.Serializer):
    """Format d'erreur structuré uniforme {code, detail} du Dashboard client."""

    code = serializers.CharField(read_only=True)
    detail = serializers.CharField(read_only=True)


class DashboardPeriodSerializer(serializers.Serializer):
    """Fenêtre temporelle effective ``[from, to)`` normalisée en UTC."""

    def get_fields(self) -> dict[str, serializers.Field]:
        """Déclare explicitement la clé réservée 'from' et 'to' pour DRF et OpenAPI."""
        return {
            "from": serializers.DateTimeField(read_only=True),
            "to": serializers.DateTimeField(read_only=True),
        }


class DashboardVerificationTotalsSerializer(serializers.Serializer):
    """Compteurs agrégés des vérifications distinguant statut technique et verdict."""

    total = serializers.IntegerField(read_only=True)
    pending = serializers.IntegerField(read_only=True)
    processing = serializers.IntegerField(read_only=True)
    completed = serializers.IntegerField(read_only=True)
    failed = serializers.IntegerField(read_only=True)
    match = serializers.IntegerField(read_only=True)
    mismatch = serializers.IntegerField(read_only=True)
    inconclusive = serializers.IntegerField(read_only=True)


class DashboardCountBreakdownItemSerializer(serializers.Serializer):
    """Ligne de ventilation par dimension non sensible."""

    key = serializers.CharField(read_only=True)
    count = serializers.IntegerField(read_only=True)


class DashboardVerificationTimeseriesItemSerializer(serializers.Serializer):
    """Point de série temporelle des vérifications tronqué en UTC."""

    period = serializers.CharField(read_only=True)
    total = serializers.IntegerField(read_only=True)
    completed = serializers.IntegerField(read_only=True)
    failed = serializers.IntegerField(read_only=True)
    match = serializers.IntegerField(read_only=True)
    mismatch = serializers.IntegerField(read_only=True)
    inconclusive = serializers.IntegerField(read_only=True)


class DashboardVerificationSummarySectionSerializer(serializers.Serializer):
    """Section vérifications de la synthèse Dashboard."""

    totals = DashboardVerificationTotalsSerializer(read_only=True)
    by_status = DashboardCountBreakdownItemSerializer(many=True, read_only=True)
    by_mode = DashboardCountBreakdownItemSerializer(many=True, read_only=True)
    by_document_type = DashboardCountBreakdownItemSerializer(many=True, read_only=True)
    by_comparison_result = DashboardCountBreakdownItemSerializer(many=True, read_only=True)
    timeseries = DashboardVerificationTimeseriesItemSerializer(many=True, read_only=True)


class DashboardResourcesSummarySerializer(serializers.Serializer):
    """Compteurs des ressources actives rattachées à l'entreprise."""

    active_members = serializers.IntegerField(read_only=True)
    active_api_keys = serializers.IntegerField(read_only=True)
    active_webhook_endpoints = serializers.IntegerField(read_only=True)


class DashboardSummaryResponseSerializer(serializers.Serializer):
    """Réponse complète de GET /api/v1/companies/{company_id}/dashboard/summary."""

    timezone = serializers.CharField(read_only=True)
    granularity = serializers.ChoiceField(choices=[("day", "Day"), ("month", "Month")])
    period = DashboardPeriodSerializer(read_only=True)
    environment = serializers.CharField(allow_null=True, read_only=True)
    verifications = DashboardVerificationSummarySectionSerializer(read_only=True)
    usage = UsageSummaryResponseSerializer(read_only=True)
    resources = DashboardResourcesSummarySerializer(read_only=True)


class DashboardVerificationDetailSerializer(VerificationDetailSerializer):
    """Projection sûre d'un dossier côté Dashboard (sans PII, image, storage_key ni sha256)."""

    processing_attempts = serializers.IntegerField(read_only=True)
    documents_purged_at = serializers.DateTimeField(allow_null=True, read_only=True)


class DashboardVerificationListResponseSerializer(serializers.Serializer):
    """Réponse paginée de l'historique des vérifications côté Dashboard."""

    count = serializers.IntegerField(read_only=True)
    next = serializers.URLField(allow_null=True, read_only=True)
    previous = serializers.URLField(allow_null=True, read_only=True)
    results = DashboardVerificationDetailSerializer(many=True, read_only=True)


class DashboardActivityItemSerializer(serializers.Serializer):
    """Événement d'audit tenant filtré (sans ip_address, user_agent ni action interne)."""

    id = serializers.UUIDField(read_only=True)
    action = serializers.ChoiceField(choices=_TENANT_ACTIVITY_ACTION_CHOICES, read_only=True)
    outcome = serializers.ChoiceField(choices=AuditOutcome.choices, read_only=True)
    actor_type = serializers.ChoiceField(choices=AuditActorType.choices, read_only=True)
    actor_user_id = serializers.UUIDField(allow_null=True, read_only=True)
    actor_api_key_id = serializers.UUIDField(allow_null=True, read_only=True)
    target_type = serializers.CharField(read_only=True)
    target_id = serializers.UUIDField(allow_null=True, read_only=True)
    request_id = serializers.CharField(read_only=True)
    metadata = serializers.SerializerMethodField()
    created_at = serializers.DateTimeField(read_only=True)

    @extend_schema_field(serializers.DictField(child=serializers.JSONField()))
    def get_metadata(self, obj: Any) -> dict[str, Any]:
        """Assainit les métadonnées pour garantir l'absence de clés réseau/PII/internes."""
        return sanitize_activity_metadata(getattr(obj, "metadata", None))


class DashboardActivityListResponseSerializer(serializers.Serializer):
    """Réponse paginée du journal d'activité récente de l'entreprise."""

    count = serializers.IntegerField(read_only=True)
    next = serializers.URLField(allow_null=True, read_only=True)
    previous = serializers.URLField(allow_null=True, read_only=True)
    results = DashboardActivityItemSerializer(many=True, read_only=True)
