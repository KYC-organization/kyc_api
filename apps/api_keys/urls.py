"""Routes URL pour les endpoints tenant de gestion des clés API B2B."""

from django.urls import path

from apps.api_keys.views import (
    APIKeyMeView,
    CompanyAPIKeyListCreateView,
    CompanyAPIKeyRevokeView,
    CompanyAPIKeyRotateView,
)

urlpatterns = [
    path(
        "api-keys/me",
        APIKeyMeView.as_view(),
        name="api-key-me",
    ),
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
