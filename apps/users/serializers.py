"""DRF serializers for CSRF, login, and logout authentication endpoints."""

from rest_framework import serializers


class CsrfTokenResponseSerializer(serializers.Serializer):
    """Response payload returned by GET /api/v1/auth/csrf."""

    csrfToken = serializers.CharField(read_only=True)


class LoginRequestSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/auth/login."""

    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, trim_whitespace=False)


class LoginResponseSerializer(serializers.Serializer):
    """Response payload returned on successful credential verification."""

    next_step = serializers.ChoiceField(
        choices=[
            "authenticated",
            "mfa_verification_required",
            "mfa_enrollment_required",
        ],
        read_only=True,
    )
