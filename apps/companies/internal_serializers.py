"""Sérialiseurs pour le RBAC interne SikaID et la revue interne des entreprises."""

from typing import Any

from rest_framework import serializers

from apps.companies.models import CompanyStatus


class InternalStaffAssignSerializer(serializers.Serializer):
    """Données d'entrée pour POST /api/v1/internal/staff/assign."""

    user_id = serializers.UUIDField()
    role_code = serializers.CharField(max_length=64, required=False, allow_blank=False)
    role_id = serializers.UUIDField(required=False)

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Exige exactement l'un des champs role_code ou role_id."""
        has_code = bool(attrs.get("role_code"))
        has_id = attrs.get("role_id") is not None
        if has_code == has_id:
            raise serializers.ValidationError(
                "Fournissez exactement l'un des champs 'role_code' ou 'role_id'."
            )
        return attrs


class InternalStaffChangeRoleSerializer(serializers.Serializer):
    """Données d'entrée pour POST /api/v1/internal/staff/<user_id>/change-role."""

    role_code = serializers.CharField(max_length=64, required=False, allow_blank=False)
    role_id = serializers.UUIDField(required=False)

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Exige exactement l'un des champs role_code ou role_id."""
        has_code = bool(attrs.get("role_code"))
        has_id = attrs.get("role_id") is not None
        if has_code == has_id:
            raise serializers.ValidationError(
                "Fournissez exactement l'un des champs 'role_code' ou 'role_id'."
            )
        return attrs


class InternalReasonSerializer(serializers.Serializer):
    """Données d'entrée exigeant un motif d'audit non vide."""

    reason = serializers.CharField(max_length=500, allow_blank=False)


class InternalApplicationRejectSerializer(serializers.Serializer):
    """Données d'entrée pour le refus d'un dossier d'onboarding ou de passage en production."""

    rejection_reason = serializers.CharField(max_length=1000, allow_blank=False)


class InternalCompanyReactivateSerializer(serializers.Serializer):
    """Données d'entrée pour réactiver une entreprise suspendue vers sandbox ou active."""

    target_status = serializers.ChoiceField(
        choices=[CompanyStatus.SANDBOX, CompanyStatus.ACTIVE],
    )
    reason = serializers.CharField(max_length=500, required=False, allow_blank=True, default="")


class InternalAssignmentSummarySerializer(serializers.Serializer):
    """Données de sortie représentant un enregistrement InternalRoleAssignment."""

    id = serializers.UUIDField()
    user_id = serializers.UUIDField()
    email = serializers.EmailField()
    is_internal_staff = serializers.BooleanField()
    role_id = serializers.UUIDField()
    role_code = serializers.CharField(allow_null=True)
    role_name = serializers.CharField()
    status = serializers.CharField()
    created_at = serializers.DateTimeField()
    suspended_at = serializers.DateTimeField(allow_null=True)
    revoked_at = serializers.DateTimeField(allow_null=True)


class InternalApplicationSummarySerializer(serializers.Serializer):
    """Données de sortie représentant un dossier CompanyApplication."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    application_type = serializers.CharField()
    status = serializers.CharField()
    legal_name = serializers.CharField()
    contact_email = serializers.CharField()
    rejection_reason = serializers.CharField()
    submitted_at = serializers.DateTimeField(allow_null=True)
    reviewed_at = serializers.DateTimeField(allow_null=True)


class InternalCompanySummarySerializer(serializers.Serializer):
    """Données de sortie représentant une entreprise sur les endpoints internes."""

    id = serializers.UUIDField()
    name = serializers.CharField()
    slug = serializers.CharField()
    country_code = serializers.CharField()
    status = serializers.CharField()
    closed_at = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()


class InternalApplicationReviewResponseSerializer(serializers.Serializer):
    """Données de sortie pour les endpoints d'approbation et de refus de dossier."""

    application = InternalApplicationSummarySerializer()
    company = InternalCompanySummarySerializer()
