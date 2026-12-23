"""Routes URL du Dashboard client (lecture seule, sans slash final)."""

from django.urls import path

from apps.dashboard.views import (
    CompanyDashboardActivityListView,
    CompanyDashboardExportUsageView,
    CompanyDashboardExportVerificationsView,
    CompanyDashboardSummaryView,
    CompanyDashboardVerificationDetailView,
    CompanyDashboardVerificationListView,
)

urlpatterns = [
    path(
        "companies/<uuid:company_id>/dashboard/summary",
        CompanyDashboardSummaryView.as_view(),
        name="company-dashboard-summary",
    ),
    path(
        "companies/<uuid:company_id>/dashboard/verifications",
        CompanyDashboardVerificationListView.as_view(),
        name="company-dashboard-verification-list",
    ),
    path(
        "companies/<uuid:company_id>/dashboard/verifications/<uuid:verification_id>",
        CompanyDashboardVerificationDetailView.as_view(),
        name="company-dashboard-verification-detail",
    ),
    path(
        "companies/<uuid:company_id>/dashboard/activity",
        CompanyDashboardActivityListView.as_view(),
        name="company-dashboard-activity-list",
    ),
    path(
        "companies/<uuid:company_id>/dashboard/exports/verifications",
        CompanyDashboardExportVerificationsView.as_view(),
        name="company-dashboard-export-verifications",
    ),
    path(
        "companies/<uuid:company_id>/dashboard/exports/usage",
        CompanyDashboardExportUsageView.as_view(),
        name="company-dashboard-export-usage",
    ),
]
