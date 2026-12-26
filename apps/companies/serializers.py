"""Sérialiseurs DRF pour les endpoints d'onboarding et de gestion d'entreprise (§7.1)."""

from rest_framework import serializers


class OnboardingApplicationCreateSerializer(serializers.Serializer):
    """Données d'entrée pour POST /api/v1/onboarding/applications (slug généré côté serveur)."""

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
        """Vérifie que country_code est un code ISO à 2 lettres en majuscules."""
        cleaned = value.strip().upper()
        if len(cleaned) != 2 or not cleaned.isalpha():
            raise serializers.ValidationError("Le code pays doit contenir 2 lettres ISO.")
        return cleaned


class OnboardingApplicationResponseSerializer(serializers.Serializer):
    """Réponse de POST /api/v1/onboarding/applications conforme à §7.1."""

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


class CompanyProfileSerializer(serializers.Serializer):
    """Réponse en lecture seule du profil d'entreprise tenant."""

    id = serializers.UUIDField(read_only=True)
    name = serializers.CharField(read_only=True)
    slug = serializers.CharField(read_only=True)
    country_code = serializers.CharField(read_only=True)
    status = serializers.CharField(read_only=True)
    closed_at = serializers.DateTimeField(read_only=True, allow_null=True)
    created_at = serializers.DateTimeField(read_only=True)


class InvitationCreateSerializer(serializers.Serializer):
    """Données d'entrée pour POST /api/v1/companies/{company_id}/invitations."""

    email = serializers.EmailField()
    role_id = serializers.UUIDField()


class InvitationSummarySerializer(serializers.Serializer):
    """Métadonnées sûres d'une invitation (n'expose jamais token_hash ni raw_token)."""

    id = serializers.UUIDField(read_only=True)
    company_id = serializers.UUIDField(read_only=True)
    email = serializers.EmailField(read_only=True)
    role_id = serializers.UUIDField(read_only=True)
    role_name = serializers.CharField(read_only=True)
    role_code = serializers.CharField(read_only=True, allow_null=True)
    status = serializers.CharField(read_only=True)
    expires_at = serializers.DateTimeField(read_only=True)
    created_at = serializers.DateTimeField(read_only=True)


class InvitationAcceptSerializer(serializers.Serializer):
    """Données d'entrée pour POST /api/v1/invitations/accept."""

    token = serializers.CharField(min_length=16, max_length=256)


class InvitationAcceptResponseSerializer(serializers.Serializer):
    """Réponse après acceptation d'une invitation d'entreprise."""

    company_id = serializers.UUIDField(read_only=True)
    membership_id = serializers.UUIDField(read_only=True)
    role_id = serializers.UUIDField(read_only=True)
    role_code = serializers.CharField(read_only=True, allow_null=True)
    reactivated = serializers.BooleanField(read_only=True)
    session_invalidated = serializers.BooleanField(read_only=True)
    mfa_enrollment_required = serializers.BooleanField(read_only=True)


class MemberSummarySerializer(serializers.Serializer):
    """Résumé d'une adhésion à une entreprise tenant."""

    id = serializers.UUIDField(read_only=True)
    user_id = serializers.UUIDField(read_only=True)
    email = serializers.EmailField(read_only=True)
    role_id = serializers.UUIDField(read_only=True)
    role_name = serializers.CharField(read_only=True)
    role_code = serializers.CharField(read_only=True, allow_null=True)
    status = serializers.CharField(read_only=True)
    joined_at = serializers.DateTimeField(read_only=True)


class MemberRoleUpdateSerializer(serializers.Serializer):
    """Données d'entrée pour PATCH /api/v1/companies/{company_id}/members/{membership_id}/role."""

    role_id = serializers.UUIDField()


class MemberRemoveSerializer(serializers.Serializer):
    """Données d'entrée optionnelles pour DELETE .../members/{membership_id}."""

    reason = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)


class RoleSummarySerializer(serializers.Serializer):
    """Représentation d'un rôle tenant avec ses codes de permissions actives."""

    id = serializers.UUIDField(read_only=True)
    company_id = serializers.UUIDField(read_only=True)
    name = serializers.CharField(read_only=True)
    code = serializers.CharField(read_only=True, allow_null=True)
    description = serializers.CharField(read_only=True)
    is_system = serializers.BooleanField(read_only=True)
    is_protected = serializers.BooleanField(read_only=True)
    permissions = serializers.ListField(child=serializers.CharField(), read_only=True)


class CustomRoleCreateSerializer(serializers.Serializer):
    """Données d'entrée pour la création d'un rôle tenant personnalisé."""

    name = serializers.CharField(max_length=120)
    description = serializers.CharField(required=False, allow_blank=True, default="")
    permissions = serializers.ListField(
        child=serializers.CharField(max_length=128),
        allow_empty=False,
    )


class CustomRoleUpdateSerializer(serializers.Serializer):
    """Données d'entrée pour la mise à jour partielle d'un rôle tenant personnalisé."""

    name = serializers.CharField(required=False, max_length=120)
    description = serializers.CharField(required=False, allow_blank=True)
    permissions = serializers.ListField(
        child=serializers.CharField(max_length=128),
        required=False,
        allow_empty=False,
    )


class OwnershipTransferSerializer(serializers.Serializer):
    """Données d'entrée pour POST /api/v1/companies/{company_id}/transfer-ownership (§5.5)."""

    target_membership_id = serializers.UUIDField()
    downgrade_role_id = serializers.UUIDField(required=False, allow_null=True, default=None)


class OwnershipTransferResponseSerializer(serializers.Serializer):
    """Réponse après transfert de propriété d'une entreprise."""

    company_id = serializers.UUIDField(read_only=True)
    new_owner_membership_id = serializers.UUIDField(read_only=True)
    former_owner_membership_id = serializers.UUIDField(read_only=True)
    former_owner_new_role_id = serializers.UUIDField(read_only=True)
    target_session_invalidated = serializers.BooleanField(read_only=True)


class CompanyCloseResponseSerializer(serializers.Serializer):
    """Réponse après fermeture définitive d'une entreprise (§7.2)."""

    company_id = serializers.UUIDField(read_only=True)
    status = serializers.CharField(read_only=True)
    closed_at = serializers.DateTimeField(read_only=True, allow_null=True, required=False)
    removed_memberships_count = serializers.IntegerField(read_only=True)
    revoked_invitations_count = serializers.IntegerField(read_only=True)
    revoked_api_keys_count = serializers.IntegerField(read_only=True)

