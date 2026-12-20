"""URL routes for the SikaID internal administration surface (/api/v1/internal/...)."""

from django.urls import path

from apps.companies.internal_views import (
    InternalApplicationApproveOnboardingView,
    InternalApplicationApproveProductionView,
    InternalApplicationRejectOnboardingView,
    InternalApplicationRejectProductionView,
    InternalCompanyCloseView,
    InternalCompanyDetailView,
    InternalCompanyListView,
    InternalCompanyReactivateView,
    InternalCompanySuspendView,
    InternalStaffAssignView,
    InternalStaffChangeRoleView,
    InternalStaffListView,
    InternalStaffReactivateView,
    InternalStaffRevokeView,
    InternalStaffSuspendView,
)

urlpatterns = [
    path("staff", InternalStaffListView.as_view(), name="internal-staff-list"),
    path("staff/assign", InternalStaffAssignView.as_view(), name="internal-staff-assign"),
    path(
        "staff/<uuid:user_id>/change-role",
        InternalStaffChangeRoleView.as_view(),
        name="internal-staff-change-role",
    ),
    path(
        "staff/<uuid:user_id>/suspend",
        InternalStaffSuspendView.as_view(),
        name="internal-staff-suspend",
    ),
    path(
        "staff/<uuid:user_id>/reactivate",
        InternalStaffReactivateView.as_view(),
        name="internal-staff-reactivate",
    ),
    path(
        "staff/<uuid:user_id>/revoke",
        InternalStaffRevokeView.as_view(),
        name="internal-staff-revoke",
    ),
    path("companies", InternalCompanyListView.as_view(), name="internal-company-list"),
    path(
        "companies/<uuid:company_id>",
        InternalCompanyDetailView.as_view(),
        name="internal-company-detail",
    ),
    path(
        "companies/<uuid:company_id>/suspend",
        InternalCompanySuspendView.as_view(),
        name="internal-company-suspend",
    ),
    path(
        "companies/<uuid:company_id>/reactivate",
        InternalCompanyReactivateView.as_view(),
        name="internal-company-reactivate",
    ),
    path(
        "companies/<uuid:company_id>/close",
        InternalCompanyCloseView.as_view(),
        name="internal-company-close",
    ),
    path(
        "applications/<uuid:application_id>/approve-onboarding",
        InternalApplicationApproveOnboardingView.as_view(),
        name="internal-application-approve-onboarding",
    ),
    path(
        "applications/<uuid:application_id>/reject-onboarding",
        InternalApplicationRejectOnboardingView.as_view(),
        name="internal-application-reject-onboarding",
    ),
    path(
        "applications/<uuid:application_id>/approve-production",
        InternalApplicationApproveProductionView.as_view(),
        name="internal-application-approve-production",
    ),
    path(
        "applications/<uuid:application_id>/reject-production",
        InternalApplicationRejectProductionView.as_view(),
        name="internal-application-reject-production",
    ),
]
