"""Configuration Django de l'application de facturation SikaID."""

from django.apps import AppConfig


class BillingConfig(AppConfig):
    """Déclare l'application apps.billing."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.billing"
    verbose_name = "Facturation B2B"
