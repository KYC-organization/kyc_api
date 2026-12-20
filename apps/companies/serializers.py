"""DRF serializers for company onboarding endpoints (§7.1)."""

from rest_framework import serializers


class OnboardingApplicationCreateSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/onboarding/applications (slug generated server-side)."""

    company_name = serializers.CharField(max_length=255)
    country_code = serializers.CharField(required=False, default="TG", min_length=2, max_length=2)
    legal_name = serializers.CharField(max_length=255)
    registration_number = serializers.CharField(max_length=128)
    tax_id = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    registered_address = serializers.CharField(required=False, allow_blank=True, default="")
    business_sector = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=128
    )
    contact_email = serializers.EmailField(required=False, allow_blank=True, default="")
    contact_phone = serializers.CharField(
        required=False, allow_blank=True, default="", max_length=32
    )

    def validate_country_code(self, value: str) -> str:
        """Ensure country_code is a 2-letter uppercase ISO code."""
        cleaned = value.strip().upper()
        if len(cleaned) != 2 or not cleaned.isalpha():
            raise serializers.ValidationError("Le code pays doit contenir 2 lettres ISO.")
        return cleaned


class OnboardingApplicationResponseSerializer(serializers.Serializer):
    """Response payload for POST /api/v1/onboarding/applications matching §7.1."""

    company_id = serializers.UUIDField(read_only=True)
    application_id = serializers.UUIDField(read_only=True)
    status = serializers.CharField(read_only=True)
    next_step = serializers.ChoiceField(
        choices=[
            "awaiting_validation",
            "mfa_verification_required",
            "mfa_enrollment_required",
            "relogin_for_mfa_verification",
            "relogin_for_mfa_enrollment",
        ],
        read_only=True,
    )
    mfa_challenge_started = serializers.BooleanField(read_only=True)
