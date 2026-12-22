"""Sérialiseurs DRF et schémas OpenAPI pour les endpoints de vérifications B2B."""

from typing import Any

from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from apps.verifications.matching.comparator import (
    VERDICT_INCONCLUSIVE,
    VERDICT_MATCH,
    VERDICT_MISMATCH,
    VERDICT_NOT_PROVIDED,
)
from apps.verifications.models import (
    VerificationComparisonResult,
    VerificationDocumentType,
    VerificationMode,
    VerificationStatus,
)

_FIELD_VERDICT_CHOICES = [
    (VERDICT_MATCH, "Match"),
    (VERDICT_MISMATCH, "Mismatch"),
    (VERDICT_INCONCLUSIVE, "Inconclusive"),
    (VERDICT_NOT_PROVIDED, "Not provided"),
]


class ErrorResponseSerializer(serializers.Serializer):
    """Format d'erreur uniforme exposé par les endpoints de vérifications."""

    code = serializers.CharField(read_only=True)
    detail = serializers.CharField(read_only=True)


class VerificationCreateRequestSerializer(serializers.Serializer):
    """Contrat multipart pour la soumission d'une demande de vérification (recto + verso requis)."""

    mode = serializers.ChoiceField(
        choices=VerificationMode.choices,
        help_text=(
            "Mode de traitement : `extraction` (interdit `declared_data`) ou `verification` "
            "(exige `declared_data` avec les 4 champs obligatoires dès le POST)."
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
    declared_data = serializers.CharField(
        required=False,
        allow_blank=False,
        help_text=(
            "Objet JSON encodé en chaîne, obligatoire en mode `verification` et refusé en mode "
            "`extraction`. Champs obligatoires : `last_name`, `first_names`, `date_of_birth` "
            "(ISO `YYYY-MM-DD` ou `JJ-MM-AAAA`), `document_number` (comparé strictement au "
            "numéro imprimé au recto `front_document_number` ; `mrz_document_number` sert "
            "uniquement aux contrôles de cohérence MRZ). Champs optionnels : `expiry_date`, "
            "`sex` (`M`/`F`), `place_of_birth`."
        ),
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


class FieldVerdictSerializer(serializers.Serializer):
    """Verdict non sensible d'un champ comparé (aucune valeur extraite ni déclarée exposée)."""

    status = serializers.ChoiceField(choices=_FIELD_VERDICT_CHOICES, read_only=True)
    reason = serializers.CharField(read_only=True)
    required = serializers.BooleanField(read_only=True)


class VerificationDetailSerializer(serializers.Serializer):
    """Représentation publique sûre d'un dossier de vérification (verdicts sans valeurs)."""

    id = serializers.UUIDField(read_only=True)
    status = serializers.ChoiceField(choices=VerificationStatus.choices, read_only=True)
    error_code = serializers.SerializerMethodField()
    comparison_result = serializers.SerializerMethodField()
    field_verdicts = serializers.SerializerMethodField()
    is_simulated = serializers.SerializerMethodField()
    environment = serializers.CharField(read_only=True)
    mode = serializers.ChoiceField(choices=VerificationMode.choices, read_only=True)
    document_type = serializers.ChoiceField(
        choices=VerificationDocumentType.choices,
        read_only=True,
    )
    country = serializers.CharField(read_only=True)
    external_reference = serializers.CharField(read_only=True)
    documents = VerificationDocumentSummarySerializer(many=True, read_only=True)
    processing_started_at = serializers.DateTimeField(allow_null=True, read_only=True)
    completed_at = serializers.DateTimeField(allow_null=True, read_only=True)
    failed_at = serializers.DateTimeField(allow_null=True, read_only=True)
    created_at = serializers.DateTimeField(read_only=True)
    updated_at = serializers.DateTimeField(read_only=True)
    expires_at = serializers.DateTimeField(read_only=True)

    @extend_schema_field(serializers.CharField(allow_null=True))
    def get_error_code(self, obj: Any) -> str | None:
        """Retourne le code d'erreur technique en cas d'échec, ou None sinon."""
        raw_code = getattr(obj, "error_code", "") or ""
        return raw_code if raw_code else None

    @extend_schema_field(
        serializers.ChoiceField(
            choices=VerificationComparisonResult.choices,
            allow_null=True,
            help_text=(
                "Verdict global (`match`, `mismatch`, `inconclusive`) en mode `verification` "
                "terminé ; `null` en mode `extraction` ou avant `completed`. `match` indique "
                "une concordance textuelle uniquement, jamais l'authenticité du document ni "
                "l'identité du porteur."
            ),
        )
    )
    def get_comparison_result(self, obj: Any) -> str | None:
        """Retourne le verdict global uniquement pour mode=verification terminé."""
        if (
            getattr(obj, "mode", None) != VerificationMode.VERIFICATION
            or getattr(obj, "status", None) != VerificationStatus.COMPLETED
        ):
            return None
        raw_result = getattr(obj, "comparison_result", "") or ""
        return raw_result if raw_result else None

    @extend_schema_field(
        serializers.DictField(
            child=FieldVerdictSerializer(),
            allow_null=True,
            help_text=(
                "Verdict par champ (`status`, `reason`, `required`) sans aucune valeur extraite ; "
                "`null` en mode `extraction` ou avant `completed`."
            ),
        )
    )
    def get_field_verdicts(self, obj: Any) -> dict[str, Any] | None:
        """Retourne les verdicts par champ uniquement pour mode=verification terminé."""
        if (
            getattr(obj, "mode", None) != VerificationMode.VERIFICATION
            or getattr(obj, "status", None) != VerificationStatus.COMPLETED
        ):
            return None
        verdicts = getattr(obj, "field_verdicts", None)
        return verdicts if verdicts else None

    @extend_schema_field(
        serializers.BooleanField(
            allow_null=True,
            help_text=(
                "Indique si le traitement terminé a été exécuté par le moteur simulé (`true`) "
                "ou un moteur OCR réel (`false`) ; `null` avant `completed`."
            ),
        )
    )
    def get_is_simulated(self, obj: Any) -> bool | None:
        """Retourne le drapeau is_simulated issu de engine_metadata une fois terminé."""
        if getattr(obj, "status", None) != VerificationStatus.COMPLETED:
            return None
        metadata = getattr(obj, "engine_metadata", None) or {}
        if "is_simulated" not in metadata:
            return None
        return bool(metadata["is_simulated"])


class VerificationListResponseSerializer(serializers.Serializer):
    """Schéma paginé retourné par GET /api/v1/verifications."""

    count = serializers.IntegerField(read_only=True)
    next = serializers.URLField(allow_null=True, read_only=True)
    previous = serializers.URLField(allow_null=True, read_only=True)
    results = VerificationDetailSerializer(many=True, read_only=True)
