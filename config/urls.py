"""Configuration des routes URL racine de l'API SikaID."""

from django.urls import include, path

from apps.common.openapi_views import (
    GatedSpectacularAPIView,
    GatedSpectacularRedocView,
    GatedSpectacularSwaggerView,
)

urlpatterns = [
    path("api/v1/", include("apps.common.urls")),
    path("api/v1/auth/", include("apps.users.urls")),
    path("api/v1/", include("apps.companies.urls")),
    path("api/v1/internal/", include("apps.companies.internal_urls")),
    path("api/v1/", include("apps.api_keys.urls")),
    path("api/v1/", include("apps.verifications.urls")),
    path("api/v1/", include("apps.webhooks.urls")),
    path("api/v1/", include("apps.usage.urls")),
    path("api/v1/", include("apps.dashboard.urls")),
    path("api/v1/", include("apps.billing.urls")),
    path("api/v1/internal/", include("apps.billing.internal_urls")),
    path("api/v1/internal/", include("apps.internal_admin.urls")),
    path("api/schema/", GatedSpectacularAPIView.as_view(), name="openapi-schema"),
    path(
        "api/docs/",
        GatedSpectacularSwaggerView.as_view(url_name="openapi-schema"),
        name="swagger-ui",
    ),
    path(
        "api/redoc/",
        GatedSpectacularRedocView.as_view(url_name="openapi-schema"),
        name="redoc-ui",
    ),
]
