"""Configuration Django de l'application webhooks."""

from django.apps import AppConfig


class WebhooksConfig(AppConfig):
    """Configuration de l'application Django pour les webhooks B2B."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.webhooks"
    verbose_name = "Webhooks"
