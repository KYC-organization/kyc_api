"""Paquet de configuration du projet Django SikaID."""

from config.celery import app as celery_app

# Expose celery_app à l'import afin que les décorateurs shared_task s'y lient automatiquement.
__all__ = ("celery_app",)
