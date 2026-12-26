"""Routes URL pour les endpoints d'authentification (/api/v1/auth/...)."""

from django.urls import path

from apps.users.views import (
    AuthMeView,
    CsrfTokenView,
    LoginView,
    LogoutView,
    MFAConfirmView,
    MFADisableView,
    MFAEnrollView,
    MFAVerifyView,
    PasswordResetConfirmView,
    PasswordResetRequestView,
    RegisterView,
    VerifyEmailView,
)

urlpatterns = [
    path("csrf", CsrfTokenView.as_view(), name="auth-csrf"),
    path("me", AuthMeView.as_view(), name="auth-me"),
    path("register", RegisterView.as_view(), name="auth-register"),
    path("verify-email", VerifyEmailView.as_view(), name="auth-verify-email"),
    path(
        "password-reset/request",
        PasswordResetRequestView.as_view(),
        name="auth-password-reset-request",
    ),
    path(
        "password-reset/confirm",
        PasswordResetConfirmView.as_view(),
        name="auth-password-reset-confirm",
    ),
    path("login", LoginView.as_view(), name="auth-login"),
    path("logout", LogoutView.as_view(), name="auth-logout"),
    path("mfa/enroll", MFAEnrollView.as_view(), name="auth-mfa-enroll"),
    path("mfa/confirm", MFAConfirmView.as_view(), name="auth-mfa-confirm"),
    path("mfa/verify", MFAVerifyView.as_view(), name="auth-mfa-verify"),
    path("mfa/disable", MFADisableView.as_view(), name="auth-mfa-disable"),
]
