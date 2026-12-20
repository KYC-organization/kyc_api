"""DRF serializers for tenant B2B API key management endpoints (§8)."""

from rest_framework import serializers

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services.lifecycle import DEFAULT_GRACE_PERIOD_HOURS


class APIKeyCreateSerializer(serializers.Serializer):
    """Input serializer for creating a new company B2B API key."""

    name = serializers.CharField(max_length=120)
    environment = serializers.ChoiceField(choices=APIKeyEnvironment.choices)
    scopes = serializers.ListField(
        child=serializers.CharField(max_length=64),
        allow_empty=False,
    )
    ttl_days = serializers.IntegerField(required=False, allow_null=True, default=None)
    expires_at = serializers.DateTimeField(required=False, allow_null=True, default=None)


class APIKeyRotateSerializer(serializers.Serializer):
    """Input serializer for rotating an existing active B2B API key."""

    grace_period_hours = serializers.IntegerField(
        required=False,
        default=DEFAULT_GRACE_PERIOD_HOURS,
    )
    new_ttl_days = serializers.IntegerField(required=False, allow_null=True, default=None)
    new_expires_at = serializers.DateTimeField(required=False, allow_null=True, default=None)


class APIKeySummarySerializer(serializers.Serializer):
    """Safe metadata serializer for API keys (never exposes key_hash or raw_key)."""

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
    """One-time creation/rotation payload exposing raw_key exactly once."""

    raw_key = serializers.CharField()


class APIKeyMeSerializer(serializers.Serializer):
    """Response payload for GET /api/v1/api-keys/me (never exposes secret or key_hash)."""

    id = serializers.UUIDField()
    prefix = serializers.CharField()
    environment = serializers.CharField()
    company_id = serializers.UUIDField()
    scopes = serializers.ListField(child=serializers.CharField())
    expires_at = serializers.DateTimeField()

