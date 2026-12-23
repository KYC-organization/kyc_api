"""Configuration Django de l'application apps.dashboard."""

from django.apps import AppConfig


class DashboardConfig(AppConfig):
    """Enregistre l'application Dashboard client (lecture seule et exports sûrs)."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.dashboard"
    verbose_name = "Dashboard"
