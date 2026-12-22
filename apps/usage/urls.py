"""Routes URL des surfaces Dashboard et B2B pour la consommation (lecture seule)."""

from django.urls import path

from apps.usage.views_b2b import B2BUsageRecordListView, B2BUsageSummaryView
from apps.usage.views_dashboard import CompanyUsageRecordListView, CompanyUsageSummaryView

urlpatterns = [
    # Surface Dashboard tenant (Session + MFA + RBAC usage.read).
    path(
        "companies/<uuid:company_id>/usage/summary",
        CompanyUsageSummaryView.as_view(),
        name="company-usage-summary",
    ),
    path(
        "companies/<uuid:company_id>/usage/records",
        CompanyUsageRecordListView.as_view(),
        name="company-usage-record-list",
    ),
    # Surface API B2B machine-à-machine (Api-Key + scope usage:read, lecture seule).
    path(
        "usage/summary",
        B2BUsageSummaryView.as_view(),
        name="b2b-usage-summary",
    ),
    path(
        "usage/records",
        B2BUsageRecordListView.as_view(),
        name="b2b-usage-record-list",
    ),
]
