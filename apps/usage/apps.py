"""Configuration Django de l'application apps.usage."""

from django.apps import AppConfig


class UsageConfig(AppConfig):
    """Enregistre l'application de suivi de consommation SikaID."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.usage"
