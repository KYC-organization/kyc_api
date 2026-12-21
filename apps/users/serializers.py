"""Sérialiseurs DRF pour les endpoints CSRF, connexion, déconnexion, MFA et compte."""

from rest_framework import serializers


class CsrfTokenResponseSerializer(serializers.Serializer):
    """Payload de réponse retourné par GET /api/v1/auth/csrf."""

    csrfToken = serializers.CharField(read_only=True)


class LoginRequestSerializer(serializers.Serializer):
    """Payload d'entrée pour POST /api/v1/auth/login."""

    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, trim_whitespace=False)


class LoginResponseSerializer(serializers.Serializer):
    """Payload de réponse retourné après vérification réussie des identifiants."""

    next_step = serializers.ChoiceField(
        choices=[
            "authenticated",
            "mfa_verification_required",
            "mfa_enrollment_required",
        ],
        read_only=True,
    )


class MFAEnrollResponseSerializer(serializers.Serializer):
    """Secret TOTP unique et URI otpauth retournés par POST /api/v1/auth/mfa/enroll."""

    secret = serializers.CharField(read_only=True)
    provisioning_uri = serializers.CharField(read_only=True)
    issuer = serializers.CharField(read_only=True)


class MFAConfirmRequestSerializer(serializers.Serializer):
    """Payload d'entrée pour POST /api/v1/auth/mfa/confirm."""

    code = serializers.CharField(write_only=True, max_length=16)


class MFAConfirmResponseSerializer(serializers.Serializer):
    """Payload de réponse retournant les codes de secours uniques à l'activation MFA."""

    next_step = serializers.CharField(read_only=True)
    recovery_codes = serializers.ListField(
        child=serializers.CharField(read_only=True),
        read_only=True,
    )


class _MFAFactorMixin(serializers.Serializer):
    """Validateur partagé exigeant exactement un code TOTP ou un recovery_code."""

    code = serializers.CharField(write_only=True, required=False, allow_blank=False, max_length=16)
    recovery_code = serializers.CharField(
        write_only=True,
        required=False,
        allow_blank=False,
        max_length=32,
    )

    def validate(self, attrs: dict[str, object]) -> dict[str, object]:
        """Exige exactement un facteur MFA (code TOTP ou recovery_code)."""
        has_totp = bool(attrs.get("code"))
        has_recovery = bool(attrs.get("recovery_code"))
        if has_totp == has_recovery:
            raise serializers.ValidationError(
                "Fournissez exactement un facteur : 'code' (TOTP) ou 'recovery_code'."
            )
        return attrs


class MFAVerifyRequestSerializer(_MFAFactorMixin):
    """Payload d'entrée pour POST /api/v1/auth/mfa/verify."""


class MFAVerifyResponseSerializer(serializers.Serializer):
    """Payload de réponse retourné après ouverture de session par vérification MFA."""

    next_step = serializers.CharField(read_only=True)


class MFADisableRequestSerializer(_MFAFactorMixin):
    """Payload d'entrée pour POST /api/v1/auth/mfa/disable."""

    current_password = serializers.CharField(write_only=True, trim_whitespace=False)


class RegisterRequestSerializer(serializers.Serializer):
    """Payload d'entrée pour POST /api/v1/auth/register."""

    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, trim_whitespace=False)
    first_name = serializers.CharField(required=False, allow_blank=True, default="", max_length=150)
    last_name = serializers.CharField(required=False, allow_blank=True, default="", max_length=150)


class GenericDetailResponseSerializer(serializers.Serializer):
    """Payload générique de réponse anti-énumération avec champ detail."""

    detail = serializers.CharField(read_only=True)


class VerifyEmailRequestSerializer(serializers.Serializer):
    """Payload d'entrée pour POST /api/v1/auth/verify-email."""

    token = serializers.CharField(write_only=True)


class PasswordResetRequestSerializer(serializers.Serializer):
    """Payload d'entrée pour POST /api/v1/auth/password-reset/request."""

    email = serializers.EmailField()


class PasswordResetConfirmSerializer(serializers.Serializer):
    """Payload d'entrée pour POST /api/v1/auth/password-reset/confirm."""

    token = serializers.CharField(write_only=True)
    new_password = serializers.CharField(write_only=True, trim_whitespace=False)
