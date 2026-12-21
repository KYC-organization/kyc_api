"""AppConfig Django pour l'application common."""

from django.apps import AppConfig


class CommonConfig(AppConfig):
    """Configuration de l'application SikaID common."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.common"
    label = "common"
