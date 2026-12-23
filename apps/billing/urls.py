"""Routes URL client lecture seule de facturation (sans slash final)."""

from django.urls import path

from apps.billing.views import (
    CompanyBillingInvoiceDetailView,
    CompanyBillingInvoiceListView,
    CompanyBillingPlanView,
    CompanyBillingStatementView,
)

urlpatterns = [
    path(
        "companies/<uuid:company_id>/billing/plan",
        CompanyBillingPlanView.as_view(),
        name="company-billing-plan",
    ),
    path(
        "companies/<uuid:company_id>/billing/statement",
        CompanyBillingStatementView.as_view(),
        name="company-billing-statement",
    ),
    path(
        "companies/<uuid:company_id>/billing/invoices",
        CompanyBillingInvoiceListView.as_view(),
        name="company-billing-invoice-list",
    ),
    path(
        "companies/<uuid:company_id>/billing/invoices/<uuid:invoice_id>",
        CompanyBillingInvoiceDetailView.as_view(),
        name="company-billing-invoice-detail",
    ),
]
