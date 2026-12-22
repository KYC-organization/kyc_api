"""Configuration Django de l'application apps.usage et branchement sans cycle."""

from django.apps import AppConfig


class UsageConfig(AppConfig):
    """Enregistre l'application de consommation et son hook atomique sur verifications."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.usage"
    verbose_name = "Usage"

    def ready(self) -> None:
        """Enregistre le service d'enregistrement atomique sur transitions terminales."""
        from apps.usage.services.recording import record_verification_usage
        from apps.verifications.services.processing import register_verification_usage_recorder

        register_verification_usage_recorder(record_verification_usage)
