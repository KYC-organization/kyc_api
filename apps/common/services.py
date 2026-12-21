"""Fonctions de service pour les contrôles de santé de la plateforme."""

from typing import Any

from django.conf import settings
from django.db import DatabaseError, connection


def check_database_connection() -> bool:
    """Vérifie que la base de données par défaut répond à une requête légère."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
    except DatabaseError:
        return False
    return True


def build_health_payload(database_ok: bool) -> dict[str, Any]:
    """Construit une réponse structurée et non sensible pour la supervision."""
    return {
        "status": "ok" if database_ok else "degraded",
        "service": "sikaid-api",
        "version": settings.API_VERSION,
        "checks": {
            "database": "ok" if database_ok else "error",
        },
    }
