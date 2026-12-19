"""SikaID Django project configuration package."""

from config.celery import app as celery_app

# Expose celery_app at package import so shared_task decorators bind to it automatically.
__all__ = ("celery_app",)
