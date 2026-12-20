"""Django AppConfig for the api_keys application."""

from django.apps import AppConfig


class ApiKeysConfig(AppConfig):
    """Configuration for the api_keys SikaID application."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.api_keys"
    label = "api_keys"
