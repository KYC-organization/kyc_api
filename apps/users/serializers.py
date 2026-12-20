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


class MFAEnrollResponseSerializer(serializers.Serializer):
    """One-time TOTP secret and otpauth URI returned by POST /api/v1/auth/mfa/enroll."""

    secret = serializers.CharField(read_only=True)
    provisioning_uri = serializers.CharField(read_only=True)
    issuer = serializers.CharField(read_only=True)


class MFAConfirmRequestSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/auth/mfa/confirm."""

    code = serializers.CharField(write_only=True, max_length=16)


class MFAConfirmResponseSerializer(serializers.Serializer):
    """Response payload returning one-time recovery codes upon MFA activation."""

    next_step = serializers.CharField(read_only=True)
    recovery_codes = serializers.ListField(
        child=serializers.CharField(read_only=True),
        read_only=True,
    )


class _MFAFactorMixin(serializers.Serializer):
    """Shared validator requiring exactly one of TOTP code or recovery_code."""

    code = serializers.CharField(write_only=True, required=False, allow_blank=False, max_length=16)
    recovery_code = serializers.CharField(
        write_only=True,
        required=False,
        allow_blank=False,
        max_length=32,
    )

    def validate(self, attrs: dict[str, object]) -> dict[str, object]:
        """Require exactly one MFA factor (TOTP code or recovery_code)."""
        has_totp = bool(attrs.get("code"))
        has_recovery = bool(attrs.get("recovery_code"))
        if has_totp == has_recovery:
            raise serializers.ValidationError(
                "Fournissez exactement un facteur : 'code' (TOTP) ou 'recovery_code'."
            )
        return attrs


class MFAVerifyRequestSerializer(_MFAFactorMixin):
    """Input payload for POST /api/v1/auth/mfa/verify."""


class MFAVerifyResponseSerializer(serializers.Serializer):
    """Response payload returned after MFA verification opens an authenticated session."""

    next_step = serializers.CharField(read_only=True)


class MFADisableRequestSerializer(_MFAFactorMixin):
    """Input payload for POST /api/v1/auth/mfa/disable."""

    current_password = serializers.CharField(write_only=True, trim_whitespace=False)


class RegisterRequestSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/auth/register."""

    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, trim_whitespace=False)
    first_name = serializers.CharField(required=False, allow_blank=True, default="", max_length=150)
    last_name = serializers.CharField(required=False, allow_blank=True, default="", max_length=150)


class GenericDetailResponseSerializer(serializers.Serializer):
    """Generic anti-enumeration detail response payload."""

    detail = serializers.CharField(read_only=True)


class VerifyEmailRequestSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/auth/verify-email."""

    token = serializers.CharField(write_only=True)


class PasswordResetRequestSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/auth/password-reset/request."""

    email = serializers.EmailField()


class PasswordResetConfirmSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/auth/password-reset/confirm."""

    token = serializers.CharField(write_only=True)
    new_password = serializers.CharField(write_only=True, trim_whitespace=False)
