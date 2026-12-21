"""Configuration de l'application Celery pour les tâches asynchrones de SikaID."""

import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.dev")

app = Celery("sikaid")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()
