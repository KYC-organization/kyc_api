"""URL routes for authentication endpoints (/api/v1/auth/...)."""

from django.urls import path

from apps.users.views import CsrfTokenView, LoginView, LogoutView

urlpatterns = [
    path("csrf", CsrfTokenView.as_view(), name="auth-csrf"),
    path("login", LoginView.as_view(), name="auth-login"),
    path("logout", LogoutView.as_view(), name="auth-logout"),
]
