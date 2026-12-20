"""URL routes for authentication endpoints (/api/v1/auth/...)."""

from django.urls import path

from apps.users.views import (
    CsrfTokenView,
    LoginView,
    LogoutView,
    MFAConfirmView,
    MFADisableView,
    MFAEnrollView,
    MFAVerifyView,
)

urlpatterns = [
    path("csrf", CsrfTokenView.as_view(), name="auth-csrf"),
    path("login", LoginView.as_view(), name="auth-login"),
    path("logout", LogoutView.as_view(), name="auth-logout"),
    path("mfa/enroll", MFAEnrollView.as_view(), name="auth-mfa-enroll"),
    path("mfa/confirm", MFAConfirmView.as_view(), name="auth-mfa-confirm"),
    path("mfa/verify", MFAVerifyView.as_view(), name="auth-mfa-verify"),
    path("mfa/disable", MFADisableView.as_view(), name="auth-mfa-disable"),
]
