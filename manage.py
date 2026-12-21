#!/usr/bin/env python
"""Utilitaire en ligne de commande Django pour les tâches d'administration."""

import os
import sys


def main() -> None:
    """Exécute les tâches d'administration avec le module de settings configuré."""
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.dev")
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Activate the Python 3.12 virtual environment "
            "and verify that requirements are installed."
        ) from exc
    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()
