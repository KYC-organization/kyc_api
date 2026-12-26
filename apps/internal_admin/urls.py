"""Routes URL d'administration interne et de support sous /api/v1/internal/ (sans slash)."""

from django.urls import path

from apps.internal_admin.views_audit import InternalAuditLogListView
from apps.internal_admin.views_overview import (
    InternalApplicationDetailView,
    InternalApplicationListView,
    InternalMeView,
    InternalOverviewView,
)
from apps.internal_admin.views_support import (
    InternalSupportCompanyNoteListCreateView,
    InternalSupportCompanyOverviewView,
    InternalSupportUsageListView,
    InternalSupportVerificationDetailView,
    InternalSupportVerificationListView,
    InternalSupportWebhookDeliveryDetailView,
    InternalSupportWebhookDeliveryListView,
    InternalSupportWebhookDeliveryReplayView,
)

urlpatterns = [
    path("me", InternalMeView.as_view(), name="internal-me"),
    path("overview", InternalOverviewView.as_view(), name="internal-overview"),
    path(
        "applications",
        InternalApplicationListView.as_view(),
        name="internal-application-list",
    ),
    path(
        "applications/<uuid:application_id>",
        InternalApplicationDetailView.as_view(),
        name="internal-application-detail",
    ),
    path(
        "audit-logs",
        InternalAuditLogListView.as_view(),
        name="internal-audit-log-list",
    ),
    path(
        "support/companies/<uuid:company_id>/overview",
        InternalSupportCompanyOverviewView.as_view(),
        name="internal-support-company-overview",
    ),
    path(
        "support/companies/<uuid:company_id>/notes",
        InternalSupportCompanyNoteListCreateView.as_view(),
        name="internal-support-company-note-list-create",
    ),
    path(
        "support/verifications",
        InternalSupportVerificationListView.as_view(),
        name="internal-support-verification-list",
    ),
    path(
        "support/verifications/<uuid:verification_id>",
        InternalSupportVerificationDetailView.as_view(),
        name="internal-support-verification-detail",
    ),
    path(
        "support/webhook-deliveries",
        InternalSupportWebhookDeliveryListView.as_view(),
        name="internal-support-webhook-delivery-list",
    ),
    path(
        "support/webhook-deliveries/<uuid:delivery_id>",
        InternalSupportWebhookDeliveryDetailView.as_view(),
        name="internal-support-webhook-delivery-detail",
    ),
    path(
        "support/webhook-deliveries/<uuid:delivery_id>/replay",
        InternalSupportWebhookDeliveryReplayView.as_view(),
        name="internal-support-webhook-delivery-replay",
    ),
    path(
        "support/usage",
        InternalSupportUsageListView.as_view(),
        name="internal-support-usage-list",
    ),
]
