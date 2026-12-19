"""DRF serializers documenting system endpoints for OpenAPI."""

from rest_framework import serializers


class HealthChecksSerializer(serializers.Serializer):
    """Individual dependency health states."""

    database = serializers.ChoiceField(choices=["ok", "error"])


class HealthResponseSerializer(serializers.Serializer):
    """Response schema for the /api/v1/health endpoint."""

    status = serializers.ChoiceField(choices=["ok", "degraded"])
    service = serializers.CharField()
    version = serializers.CharField()
    checks = HealthChecksSerializer()
