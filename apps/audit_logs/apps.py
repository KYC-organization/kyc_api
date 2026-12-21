"""AppConfig Django pour l'application audit_logs."""

from django.apps import AppConfig


class AuditLogsConfig(AppConfig):
    """Configuration de l'application SikaID audit_logs."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.audit_logs"
    label = "audit_logs"
