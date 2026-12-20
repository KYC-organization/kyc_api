"""URL routes for tenant B2B API key management endpoints."""

from django.urls import path

from apps.api_keys.views import (
    CompanyAPIKeyListCreateView,
    CompanyAPIKeyRevokeView,
    CompanyAPIKeyRotateView,
)

urlpatterns = [
    path(
        "companies/<uuid:company_id>/api-keys",
        CompanyAPIKeyListCreateView.as_view(),
        name="company-api-key-list-create",
    ),
    path(
        "companies/<uuid:company_id>/api-keys/<uuid:api_key_id>/rotate",
        CompanyAPIKeyRotateView.as_view(),
        name="company-api-key-rotate",
    ),
    path(
        "companies/<uuid:company_id>/api-keys/<uuid:api_key_id>/revoke",
        CompanyAPIKeyRevokeView.as_view(),
        name="company-api-key-revoke",
    ),
]
