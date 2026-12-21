"""Sérialiseurs DRF et schémas OpenAPI pour les endpoints de vérifications B2B."""

from rest_framework import serializers

from apps.verifications.models import (
    VerificationDocumentType,
    VerificationMode,
    VerificationStatus,
)


class ErrorResponseSerializer(serializers.Serializer):
    """Format d'erreur uniforme exposé par les endpoints de vérifications."""

    code = serializers.CharField(read_only=True)
    detail = serializers.CharField(read_only=True)


class VerificationCreateRequestSerializer(serializers.Serializer):
    """Contrat multipart pour la soumission d'une demande de vérification (recto + verso requis)."""

    mode = serializers.ChoiceField(
        choices=[(VerificationMode.EXTRACTION, "Extraction")],
        help_text=(
            "Seul le mode `extraction` est disponible en Phase 3B (`verification` en Phase 5)."
        ),
    )
    document_type = serializers.ChoiceField(
        choices=VerificationDocumentType.choices,
        required=False,
        default=VerificationDocumentType.NATIONAL_ID,
    )
    country = serializers.CharField(required=False, default="TG", max_length=2)
    external_reference = serializers.CharField(
        required=False,
        allow_blank=True,
        default="",
        max_length=128,
    )
    front = serializers.FileField(required=True, help_text="Image recto obligatoire.")
    back = serializers.FileField(required=True, help_text="Image verso obligatoire.")


class VerificationDocumentSummarySerializer(serializers.Serializer):
    """Métadonnées sûres d'un document stocké (jamais storage_key, chemin ni sha256)."""

    id = serializers.UUIDField(read_only=True)
    document_side = serializers.CharField(read_only=True)
    content_type = serializers.CharField(read_only=True)
    size_bytes = serializers.IntegerField(read_only=True)
    created_at = serializers.DateTimeField(read_only=True)


class VerificationDetailSerializer(serializers.Serializer):
    """Représentation publique sûre d'un dossier de vérification."""

    id = serializers.UUIDField(read_only=True)
    status = serializers.ChoiceField(choices=VerificationStatus.choices, read_only=True)
    environment = serializers.CharField(read_only=True)
    mode = serializers.ChoiceField(choices=VerificationMode.choices, read_only=True)
    document_type = serializers.ChoiceField(
        choices=VerificationDocumentType.choices,
        read_only=True,
    )
    country = serializers.CharField(read_only=True)
    external_reference = serializers.CharField(read_only=True)
    documents = VerificationDocumentSummarySerializer(many=True, read_only=True)
    created_at = serializers.DateTimeField(read_only=True)
    updated_at = serializers.DateTimeField(read_only=True)
    expires_at = serializers.DateTimeField(read_only=True)


class VerificationListResponseSerializer(serializers.Serializer):
    """Schéma paginé retourné par GET /api/v1/verifications."""

    count = serializers.IntegerField(read_only=True)
    next = serializers.URLField(allow_null=True, read_only=True)
    previous = serializers.URLField(allow_null=True, read_only=True)
    results = VerificationDetailSerializer(many=True, read_only=True)
