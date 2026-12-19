"""Service functions for platform health checks."""

from typing import Any

from django.conf import settings
from django.db import DatabaseError, connection


def check_database_connection() -> bool:
    """Verify that the default database answers a lightweight query."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
    except DatabaseError:
        return False
    return True


def build_health_payload(database_ok: bool) -> dict[str, Any]:
    """Build a structured, non-sensitive health payload for monitoring."""
    return {
        "status": "ok" if database_ok else "degraded",
        "service": "sikaid-api",
        "version": settings.API_VERSION,
        "checks": {
            "database": "ok" if database_ok else "error",
        },
    }
