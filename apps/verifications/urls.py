"""Routes HTTP B2B de l'application verifications (sans slash final)."""

from django.urls import path

from apps.verifications.views import (
    VerificationDetailView,
    VerificationListCreateView,
)

urlpatterns = [
    path(
        "verifications",
        VerificationListCreateView.as_view(),
        name="verification-list-create",
    ),
    path(
        "verifications/<uuid:verification_id>",
        VerificationDetailView.as_view(),
        name="verification-detail",
    ),
]
