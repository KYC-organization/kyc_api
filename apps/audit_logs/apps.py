"""Django AppConfig for the audit_logs application."""

from django.apps import AppConfig


class AuditLogsConfig(AppConfig):
    """Configuration for the audit_logs SikaID application."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.audit_logs"
    label = "audit_logs"
