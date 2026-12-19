"""Django AppConfig for the common application."""

from django.apps import AppConfig


class CommonConfig(AppConfig):
    """Configuration for the common SikaID application."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.common"
    label = "common"
