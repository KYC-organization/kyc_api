"""Serializers DRF typés (OpenAPI) pour la gestion et l'historique des webhooks."""

from typing import Any

from rest_framework import serializers

from apps.api_keys.models import APIKeyEnvironment
from apps.webhooks.models import (
    WebhookDeliveryStatus,
    WebhookEventType,
)


class WebhookErrorResponseSerializer(serializers.Serializer):
    """Format d'erreur structuré uniforme {code, detail} de l'API webhooks."""

    code = serializers.CharField()
    detail = serializers.CharField()


class WebhookEndpointCreateSerializer(serializers.Serializer):
    """Entrée de création d'un endpoint webhook côté Dashboard."""

    environment = serializers.ChoiceField(choices=APIKeyEnvironment.choices)
    url = serializers.CharField(max_length=512)
    description = serializers.CharField(
        max_length=255,
        required=False,
        allow_blank=True,
        default="",
    )
    events = serializers.ListField(
        child=serializers.ChoiceField(choices=WebhookEventType.choices),
        allow_empty=False,
    )


class WebhookEndpointUpdateSerializer(serializers.Serializer):
    """Entrée de mise à jour partielle d'un endpoint webhook côté Dashboard."""

    url = serializers.CharField(max_length=512, required=False)
    description = serializers.CharField(max_length=255, required=False, allow_blank=True)
    events = serializers.ListField(
        child=serializers.ChoiceField(choices=WebhookEventType.choices),
        allow_empty=False,
        required=False,
    )
    is_active = serializers.BooleanField(required=False)

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Exige au moins un champ modifiable lors d'un PATCH."""
        if not attrs:
            raise serializers.ValidationError("Au moins un champ à mettre à jour est requis.")
        return attrs


class WebhookEndpointSerializer(serializers.Serializer):
    """Métadonnées sûres d'un endpoint webhook (jamais de secret chiffré ni en clair)."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    environment = serializers.ChoiceField(choices=APIKeyEnvironment.choices)
    url = serializers.CharField()
    description = serializers.CharField()
    events = serializers.ListField(child=serializers.CharField(), source="subscribed_events")
    secret_prefix = serializers.CharField()
    is_active = serializers.BooleanField()
    deleted_at = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


class WebhookEndpointCreatedSerializer(WebhookEndpointSerializer):
    """Réponse unique de création incluant signing_secret (affiché une seule fois)."""

    signing_secret = serializers.CharField()


class WebhookSecretRotatedSerializer(serializers.Serializer):
    """Réponse unique de rotation immédiate incluant le nouveau signing_secret."""

    id = serializers.UUIDField()
    secret_prefix = serializers.CharField()
    signing_secret = serializers.CharField()
    rotated_at = serializers.DateTimeField()


class WebhookDeliverySummarySerializer(serializers.Serializer):
    """Résumé sûr d'une livraison webhook (jamais de corps de réponse client ni PII)."""

    id = serializers.UUIDField()
    endpoint_id = serializers.UUIDField()
    environment = serializers.ChoiceField(choices=APIKeyEnvironment.choices)
    event_id = serializers.UUIDField()
    event_type = serializers.ChoiceField(choices=WebhookEventType.choices)
    verification_id = serializers.UUIDField(allow_null=True)
    status = serializers.ChoiceField(choices=WebhookDeliveryStatus.choices)
    attempt_count = serializers.IntegerField()
    max_attempts = serializers.IntegerField()
    next_retry_at = serializers.DateTimeField(allow_null=True)
    last_http_status = serializers.IntegerField(allow_null=True)
    last_error_code = serializers.CharField()
    last_duration_ms = serializers.IntegerField(allow_null=True)
    delivered_at = serializers.DateTimeField(allow_null=True)
    failed_at = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


class WebhookDeliveryDetailSerializer(WebhookDeliverySummarySerializer):
    """Détail d'une livraison incluant le payload non-PII envoyé au client."""

    payload = serializers.JSONField()


class WebhookEndpointListResponseSerializer(serializers.Serializer):
    """Réponse paginée de la liste des endpoints webhook."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = WebhookEndpointSerializer(many=True)


class WebhookDeliveryListResponseSerializer(serializers.Serializer):
    """Réponse paginée de l'historique des livraisons webhook."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = WebhookDeliverySummarySerializer(many=True)
