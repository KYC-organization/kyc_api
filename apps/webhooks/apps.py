"""Configuration Django de l'application webhooks et enregistrement des hooks sans cycle."""

from django.apps import AppConfig


class WebhooksConfig(AppConfig):
    """Configuration de l'application Django pour les webhooks B2B."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.webhooks"
    verbose_name = "Webhooks"

    def ready(self) -> None:
        """Enregistre le hook de notification sur les transitions terminales des vérifications."""
        from apps.verifications.services.processing import register_verification_terminal_hook
        from apps.webhooks.services.dispatch import dispatch_verification_terminal_event

        register_verification_terminal_hook(dispatch_verification_terminal_event)
