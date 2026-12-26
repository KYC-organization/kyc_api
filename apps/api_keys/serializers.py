"""Sérialiseurs DRF pour les endpoints tenant de gestion des clés API B2B (§8)."""

from rest_framework import serializers

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services.lifecycle import DEFAULT_GRACE_PERIOD_HOURS


class APIKeyCreateSerializer(serializers.Serializer):
    """Sérialiseur d'entrée pour la création d'une nouvelle clé API B2B d'entreprise."""

    name = serializers.CharField(max_length=120)
    environment = serializers.ChoiceField(choices=APIKeyEnvironment.choices)
    scopes = serializers.ListField(
        child=serializers.CharField(max_length=64),
        allow_empty=False,
    )
    ttl_days = serializers.IntegerField(required=False, allow_null=True, default=None)
    expires_at = serializers.DateTimeField(required=False, allow_null=True, default=None)


class APIKeyRotateSerializer(serializers.Serializer):
    """Sérialiseur d'entrée pour la rotation d'une clé API B2B active existante."""

    grace_period_hours = serializers.IntegerField(
        required=False,
        default=DEFAULT_GRACE_PERIOD_HOURS,
    )
    new_ttl_days = serializers.IntegerField(required=False, allow_null=True, default=None)
    new_expires_at = serializers.DateTimeField(required=False, allow_null=True, default=None)


class APIKeySummarySerializer(serializers.Serializer):
    """Sérialiseur sûr des métadonnées de clé API (n'expose jamais key_hash ni raw_key)."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    name = serializers.CharField()
    environment = serializers.CharField()
    prefix = serializers.CharField()
    status = serializers.CharField()
    default_ttl_days = serializers.IntegerField()
    expires_at = serializers.DateTimeField()
    revoked_at = serializers.DateTimeField(allow_null=True)
    rotated_from_id = serializers.UUIDField(allow_null=True)
    scopes = serializers.ListField(child=serializers.CharField())
    created_at = serializers.DateTimeField()


class APIKeyCreatedResponseSerializer(APIKeySummarySerializer):
    """Réponse unique de création/rotation exposant raw_key une seule fois."""

    raw_key = serializers.CharField()


class APIKeyMeSerializer(serializers.Serializer):
    """Réponse de GET /api/v1/api-keys/me (n'expose jamais le secret ni key_hash)."""

    id = serializers.UUIDField()
    prefix = serializers.CharField()
    environment = serializers.CharField()
    company_id = serializers.UUIDField()
    scopes = serializers.ListField(child=serializers.CharField())
    expires_at = serializers.DateTimeField()


class APIKeyErrorResponseSerializer(serializers.Serializer):
    """Format d'erreur structuré uniforme {code, detail} des endpoints clés API."""

    code = serializers.CharField()
    detail = serializers.CharField()
