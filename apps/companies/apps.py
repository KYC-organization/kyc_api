"""Django AppConfig for the companies application."""

from django.apps import AppConfig


class CompaniesConfig(AppConfig):
    """Configuration for the companies SikaID application."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.companies"
    label = "companies"
