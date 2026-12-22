"""Serializers DRF typés (OpenAPI) pour la consultation de consommation (zéro PII, zéro prix)."""

from rest_framework import serializers

from apps.api_keys.models import APIKeyEnvironment
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageVerificationStatus,
)
from apps.verifications.models import VerificationComparisonResult, VerificationDocumentType


class UsageErrorResponseSerializer(serializers.Serializer):
    """Format d'erreur structuré uniforme {code, detail} des endpoints de consommation."""

    code = serializers.CharField()
    detail = serializers.CharField()


class UsageRecordSerializer(serializers.Serializer):
    """Enregistrement immuable de consommation exposé en lecture seule (aucune PII, aucun prix)."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    environment = serializers.ChoiceField(choices=APIKeyEnvironment.choices)
    verification_id = serializers.UUIDField()
    api_key_id = serializers.UUIDField()
    operation_type = serializers.ChoiceField(choices=UsageOperationType.choices)
    document_type = serializers.ChoiceField(choices=VerificationDocumentType.choices)
    country = serializers.CharField()
    verification_status = serializers.ChoiceField(choices=UsageVerificationStatus.choices)
    comparison_result = serializers.CharField(allow_blank=True)
    error_code = serializers.CharField(allow_blank=True)
    is_simulated = serializers.BooleanField()
    units = serializers.IntegerField(min_value=1)
    billing_status = serializers.ChoiceField(choices=UsageBillingStatus.choices)
    occurred_at = serializers.DateTimeField()
    created_at = serializers.DateTimeField()


class UsageRecordListResponseSerializer(serializers.Serializer):
    """Réponse paginée de la liste des enregistrements de consommation."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = UsageRecordSerializer(many=True)


class UsagePeriodSerializer(serializers.Serializer):
    """Fenêtre temporelle effective ``[from, to)`` normalisée en UTC."""

    def get_fields(self) -> dict[str, serializers.Field]:
        """Déclare explicitement la clé réservée 'from' et 'to' pour DRF et OpenAPI."""
        return {
            "from": serializers.DateTimeField(allow_null=True),
            "to": serializers.DateTimeField(allow_null=True),
        }


class UsageSummaryFiltersSerializer(serializers.Serializer):
    """Filtres métier appliqués lors du calcul du résumé de consommation."""

    environment = serializers.ChoiceField(choices=APIKeyEnvironment.choices, allow_null=True)
    verification_status = serializers.ChoiceField(
        choices=UsageVerificationStatus.choices,
        allow_null=True,
    )
    billing_status = serializers.ChoiceField(choices=UsageBillingStatus.choices, allow_null=True)
    operation_type = serializers.ChoiceField(choices=UsageOperationType.choices, allow_null=True)
    document_type = serializers.ChoiceField(
        choices=VerificationDocumentType.choices,
        allow_null=True,
    )
    comparison_result = serializers.ChoiceField(
        choices=VerificationComparisonResult.choices,
        allow_null=True,
    )
    api_key_id = serializers.UUIDField(allow_null=True)


class UsageTotalsSerializer(serializers.Serializer):
    """Totaux agrégés d'enregistrements et d'unités (zéro montant financier)."""

    total_records = serializers.IntegerField()
    total_units = serializers.IntegerField()
    counted_units = serializers.IntegerField()
    not_counted_units = serializers.IntegerField()
    pending_rule_units = serializers.IntegerField()
    completed_records = serializers.IntegerField()
    failed_records = serializers.IntegerField()
    simulated_records = serializers.IntegerField()


class UsageBreakdownItemSerializer(serializers.Serializer):
    """Ligne de ventilation agrégée pour un axe de regroupement sans PII."""

    key = serializers.CharField()
    records = serializers.IntegerField()
    units = serializers.IntegerField()
    counted_units = serializers.IntegerField()
    not_counted_units = serializers.IntegerField()
    pending_rule_units = serializers.IntegerField()


class UsageTimeseriesItemSerializer(serializers.Serializer):
    """Point de série temporelle calendaire (YYYY-MM-DD ou YYYY-MM) en UTC."""

    period = serializers.CharField()
    records = serializers.IntegerField()
    units = serializers.IntegerField()
    counted_units = serializers.IntegerField()
    not_counted_units = serializers.IntegerField()
    pending_rule_units = serializers.IntegerField()
    completed_records = serializers.IntegerField()
    failed_records = serializers.IntegerField()


class UsageSummaryResponseSerializer(serializers.Serializer):
    """Réponse complète du résumé agrégé de consommation en UTC."""

    timezone = serializers.CharField()
    granularity = serializers.ChoiceField(choices=[("day", "Day"), ("month", "Month")])
    period = UsagePeriodSerializer()
    filters = UsageSummaryFiltersSerializer()
    totals = UsageTotalsSerializer()
    by_environment = UsageBreakdownItemSerializer(many=True)
    by_verification_status = UsageBreakdownItemSerializer(many=True)
    by_billing_status = UsageBreakdownItemSerializer(many=True)
    by_operation_type = UsageBreakdownItemSerializer(many=True)
    by_document_type = UsageBreakdownItemSerializer(many=True)
    by_comparison_result = UsageBreakdownItemSerializer(many=True)
    timeseries = UsageTimeseriesItemSerializer(many=True)
