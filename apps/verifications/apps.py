"""AppConfig for the verifications application."""

from django.apps import AppConfig


class VerificationsConfig(AppConfig):
    """Django application configuration for document verifications."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.verifications"
    verbose_name = "Verifications"
