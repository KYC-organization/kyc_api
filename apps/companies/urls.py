"""URL routes for company onboarding and tenant management endpoints."""

from django.urls import path

from apps.companies.views import OnboardingApplicationCreateView

urlpatterns = [
    path(
        "onboarding/applications",
        OnboardingApplicationCreateView.as_view(),
        name="onboarding-application-create",
    ),
]
