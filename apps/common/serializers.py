"""Sérialiseurs DRF documentant les endpoints système pour OpenAPI."""

from rest_framework import serializers


class HealthChecksSerializer(serializers.Serializer):
    """États de santé individuels des dépendances."""

    database = serializers.ChoiceField(choices=["ok", "error"])


class HealthResponseSerializer(serializers.Serializer):
    """Schéma de réponse pour l'endpoint /api/v1/health."""

    status = serializers.ChoiceField(choices=["ok", "degraded"])
    service = serializers.CharField()
    version = serializers.CharField()
    checks = HealthChecksSerializer()
