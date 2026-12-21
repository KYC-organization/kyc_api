"""Configuration Django de l'application verifications."""

from django.apps import AppConfig


class VerificationsConfig(AppConfig):
    """Configuration de l'application Django pour les vérifications documentaires."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.verifications"
    verbose_name = "Verifications"
