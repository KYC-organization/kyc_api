"""Requêtes de lecture tenant-scopées pour les endpoints et livraisons webhook."""

import uuid

from django.db.models import QuerySet

from apps.webhooks.exceptions import WebhookNotFoundError
from apps.webhooks.models import WebhookDelivery, WebhookEndpoint


def list_company_endpoints(
    *,
    company_id: uuid.UUID,
    environment: str | None = None,
    include_deleted: bool = False,
) -> QuerySet[WebhookEndpoint]:
    """Liste les endpoints webhook strictement cloisonnés à une entreprise (et env optionnel)."""
    qs = WebhookEndpoint.objects.for_company(company_id)
    if environment:
        qs = qs.filter(environment=environment)
    if not include_deleted:
        qs = qs.not_deleted()
    return qs.order_by("-created_at")


def get_company_endpoint(
    *,
    company_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    environment: str | None = None,
) -> WebhookEndpoint:
    """Retourne un endpoint du tenant ou lève 404 (jamais 403 inter-tenant)."""
    qs = WebhookEndpoint.objects.for_company(company_id)
    if environment:
        qs = qs.filter(environment=environment)
    endpoint = qs.filter(pk=endpoint_id).first()
    if endpoint is None:
        raise WebhookNotFoundError()
    return endpoint


def filter_company_deliveries(
    *,
    company_id: uuid.UUID,
    environment: str | None = None,
    endpoint_id: uuid.UUID | None = None,
    status: str | None = None,
    event_type: str | None = None,
    verification_id: uuid.UUID | None = None,
) -> QuerySet[WebhookDelivery]:
    """Filtre l'historique des livraisons dans le périmètre tenant (endpoints supprimés inclus)."""
    qs = WebhookDelivery.objects.for_company(company_id)
    if environment:
        qs = qs.filter(environment=environment)
    if endpoint_id is not None:
        qs = qs.filter(endpoint_id=endpoint_id)
    if status:
        qs = qs.filter(status=status)
    if event_type:
        qs = qs.filter(event_type=event_type)
    if verification_id is not None:
        qs = qs.filter(verification_id=verification_id)
    return qs.order_by("-created_at")


def get_company_delivery(
    *,
    company_id: uuid.UUID,
    delivery_id: uuid.UUID,
    environment: str | None = None,
) -> WebhookDelivery:
    """Retourne une livraison du tenant ou lève 404 (jamais 403 inter-tenant)."""
    qs = WebhookDelivery.objects.for_company(company_id)
    if environment:
        qs = qs.filter(environment=environment)
    delivery = qs.filter(pk=delivery_id).first()
    if delivery is None:
        raise WebhookNotFoundError()
    return delivery
