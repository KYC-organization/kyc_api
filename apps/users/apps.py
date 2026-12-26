"""AppConfig Django pour l'application users."""

from django.apps import AppConfig


class UsersConfig(AppConfig):
    """Configuration de l'application SikaID users."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.users"
    label = "users"

    def ready(self) -> None:
        """Enregistre l'extension drf-spectacular pour PreAuthCookieAuthentication."""
        import apps.users.openapi  # noqa: F401
