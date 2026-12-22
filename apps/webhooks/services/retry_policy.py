"""Politique de retry, délais de backoff avec jitter et seuils de rattrapage webhook."""

import random

from django.conf import settings

WEBHOOKS_QUEUE = "webhooks"
ERROR_MAX_ATTEMPTS_EXCEEDED = "WEBHOOK_MAX_ATTEMPTS_EXCEEDED"
ERROR_ENDPOINT_DISABLED = "WEBHOOK_ENDPOINT_DISABLED"
ERROR_SECRET_UNAVAILABLE = "WEBHOOK_SECRET_UNAVAILABLE"


def get_max_delivery_attempts() -> int:
    """Retourne le plafond unique cumulé des tentatives de livraison webhook."""
    return max(1, int(getattr(settings, "WEBHOOK_MAX_DELIVERY_ATTEMPTS", 5)))


def compute_retry_delay_seconds(
    attempt: int,
    *,
    rng: random.Random | None = None,
) -> int:
    """Calcule un backoff exponentiel borné avec jitter (±20 %) avant nouvelle tentative."""
    base_delay = max(1, int(getattr(settings, "WEBHOOK_RETRY_BASE_DELAY_SECONDS", 15)))
    max_delay = max(
        base_delay,
        int(getattr(settings, "WEBHOOK_RETRY_MAX_DELAY_SECONDS", 3600)),
    )
    raw_delay = min(base_delay * (2 ** max(0, attempt - 1)), max_delay)
    generator = rng if rng is not None else random.SystemRandom()
    jitter_factor = generator.uniform(0.8, 1.2)
    return max(1, min(int(round(raw_delay * jitter_factor)), max_delay))


def get_stale_delivering_seconds() -> int:
    """Retourne le délai au-delà duquel une livraison en delivering est jugée bloquée."""
    return max(1, int(getattr(settings, "WEBHOOK_STALE_DELIVERING_SECONDS", 300)))


def get_stale_pending_seconds() -> int:
    """Retourne le délai au-delà duquel une livraison pending orpheline est ré-enfilée."""
    return max(1, int(getattr(settings, "WEBHOOK_STALE_PENDING_SECONDS", 300)))
