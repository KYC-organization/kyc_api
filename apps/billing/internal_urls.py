"""Routes URL internes de facturation sous /api/v1/internal/ (sans slash final)."""

from django.urls import path

from apps.billing.internal_views import (
    InternalBillingCompanyAssignmentListCreateView,
    InternalBillingInvoiceDetailView,
    InternalBillingInvoiceDraftCreateView,
    InternalBillingInvoiceIssueView,
    InternalBillingInvoiceListView,
    InternalBillingInvoiceVoidView,
    InternalBillingPaymentCreateView,
    InternalBillingPlanListCreateView,
    InternalBillingPlanRateListCreateView,
)

urlpatterns = [
    path(
        "billing/plans",
        InternalBillingPlanListCreateView.as_view(),
        name="internal-billing-plan-list-create",
    ),
    path(
        "billing/plans/<uuid:plan_id>/rates",
        InternalBillingPlanRateListCreateView.as_view(),
        name="internal-billing-plan-rate-list-create",
    ),
    path(
        "billing/companies/<uuid:company_id>/assignments",
        InternalBillingCompanyAssignmentListCreateView.as_view(),
        name="internal-billing-company-assignment-list-create",
    ),
    path(
        "billing/invoices",
        InternalBillingInvoiceListView.as_view(),
        name="internal-billing-invoice-list",
    ),
    path(
        "billing/invoices/draft",
        InternalBillingInvoiceDraftCreateView.as_view(),
        name="internal-billing-invoice-draft-create",
    ),
    path(
        "billing/invoices/<uuid:invoice_id>",
        InternalBillingInvoiceDetailView.as_view(),
        name="internal-billing-invoice-detail",
    ),
    path(
        "billing/invoices/<uuid:invoice_id>/issue",
        InternalBillingInvoiceIssueView.as_view(),
        name="internal-billing-invoice-issue",
    ),
    path(
        "billing/invoices/<uuid:invoice_id>/void",
        InternalBillingInvoiceVoidView.as_view(),
        name="internal-billing-invoice-void",
    ),
    path(
        "billing/invoices/<uuid:invoice_id>/payments",
        InternalBillingPaymentCreateView.as_view(),
        name="internal-billing-payment-create",
    ),
]
