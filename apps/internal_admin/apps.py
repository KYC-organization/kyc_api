"""Configuration Django de l'application d'administration interne SikaID."""

from django.apps import AppConfig


class InternalAdminConfig(AppConfig):
    """Déclare l'application apps.internal_admin."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.internal_admin"
    verbose_name = "Administration interne"
