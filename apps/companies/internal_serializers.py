"""Serializers for SikaID internal staff RBAC and internal company review endpoints."""

from typing import Any

from rest_framework import serializers

from apps.companies.models import CompanyStatus


class InternalStaffAssignSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/internal/staff/assign."""

    user_id = serializers.UUIDField()
    role_code = serializers.CharField(max_length=64, required=False, allow_blank=False)
    role_id = serializers.UUIDField(required=False)

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Require exactly one of role_code or role_id."""
        has_code = bool(attrs.get("role_code"))
        has_id = attrs.get("role_id") is not None
        if has_code == has_id:
            raise serializers.ValidationError(
                "Fournissez exactement l'un des champs 'role_code' ou 'role_id'."
            )
        return attrs


class InternalStaffChangeRoleSerializer(serializers.Serializer):
    """Input payload for POST /api/v1/internal/staff/<user_id>/change-role."""

    role_code = serializers.CharField(max_length=64, required=False, allow_blank=False)
    role_id = serializers.UUIDField(required=False)

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Require exactly one of role_code or role_id."""
        has_code = bool(attrs.get("role_code"))
        has_id = attrs.get("role_id") is not None
        if has_code == has_id:
            raise serializers.ValidationError(
                "Fournissez exactement l'un des champs 'role_code' ou 'role_id'."
            )
        return attrs


class InternalReasonSerializer(serializers.Serializer):
    """Input payload requiring a non-empty audit reason."""

    reason = serializers.CharField(max_length=500, allow_blank=False)


class InternalApplicationRejectSerializer(serializers.Serializer):
    """Input payload for rejecting an onboarding or production upgrade application."""

    rejection_reason = serializers.CharField(max_length=1000, allow_blank=False)


class InternalCompanyReactivateSerializer(serializers.Serializer):
    """Input payload for reactivating a suspended company into sandbox or active."""

    target_status = serializers.ChoiceField(
        choices=[CompanyStatus.SANDBOX, CompanyStatus.ACTIVE],
    )
    reason = serializers.CharField(max_length=500, required=False, allow_blank=True, default="")


class InternalAssignmentSummarySerializer(serializers.Serializer):
    """Output payload representing an InternalRoleAssignment record."""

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
    """Output payload representing a CompanyApplication."""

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
    """Output payload representing a Company on internal endpoints."""

    id = serializers.UUIDField()
    name = serializers.CharField()
    slug = serializers.CharField()
    country_code = serializers.CharField()
    status = serializers.CharField()
    closed_at = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()


class InternalApplicationReviewResponseSerializer(serializers.Serializer):
    """Output payload for application approval/rejection endpoints."""

    application = InternalApplicationSummarySerializer()
    company = InternalCompanySummarySerializer()
