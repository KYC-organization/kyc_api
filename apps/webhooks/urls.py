"""Routes URL des surfaces Dashboard et B2B pour les webhooks."""

from django.urls import path

from apps.webhooks.views_b2b import (
    B2BWebhookDeliveryDetailView,
    B2BWebhookDeliveryListView,
    B2BWebhookEndpointListView,
)
from apps.webhooks.views_dashboard import (
    CompanyWebhookDeliveryDetailView,
    CompanyWebhookDeliveryListView,
    CompanyWebhookDetailView,
    CompanyWebhookListCreateView,
    CompanyWebhookRotateSecretView,
)

urlpatterns = [
    # Surface Dashboard tenant (Session + CSRF + MFA + RBAC).
    path(
        "companies/<uuid:company_id>/webhooks",
        CompanyWebhookListCreateView.as_view(),
        name="company-webhook-list-create",
    ),
    path(
        "companies/<uuid:company_id>/webhooks/deliveries",
        CompanyWebhookDeliveryListView.as_view(),
        name="company-webhook-delivery-list",
    ),
    path(
        "companies/<uuid:company_id>/webhooks/deliveries/<uuid:delivery_id>",
        CompanyWebhookDeliveryDetailView.as_view(),
        name="company-webhook-delivery-detail",
    ),
    path(
        "companies/<uuid:company_id>/webhooks/<uuid:webhook_id>",
        CompanyWebhookDetailView.as_view(),
        name="company-webhook-detail",
    ),
    path(
        "companies/<uuid:company_id>/webhooks/<uuid:webhook_id>/rotate-secret",
        CompanyWebhookRotateSecretView.as_view(),
        name="company-webhook-rotate-secret",
    ),
    # Surface API B2B machine-à-machine (Api-Key + scope webhooks:read, lecture seule).
    path(
        "webhooks",
        B2BWebhookEndpointListView.as_view(),
        name="b2b-webhook-list",
    ),
    path(
        "webhooks/deliveries",
        B2BWebhookDeliveryListView.as_view(),
        name="b2b-webhook-delivery-list",
    ),
    path(
        "webhooks/deliveries/<uuid:delivery_id>",
        B2BWebhookDeliveryDetailView.as_view(),
        name="b2b-webhook-delivery-detail",
    ),
]
