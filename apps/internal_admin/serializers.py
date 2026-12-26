"""Sérialiseurs DRF d'administration interne et support (zéro PII ni fuite de secret)."""

from rest_framework import serializers

from apps.internal_admin.models import InternalSupportNoteCategory


class InternalAdminErrorResponseSerializer(serializers.Serializer):
    """Réponse d'erreur uniforme {code, detail}."""

    code = serializers.CharField()
    detail = serializers.CharField()


class InternalMeUserSerializer(serializers.Serializer):
    """Identité minimale du staff interne retournée par GET /api/v1/internal/me."""

    id = serializers.UUIDField(read_only=True)
    email = serializers.EmailField(read_only=True)


class InternalMeRoleSerializer(serializers.Serializer):
    """Rôle interne actif retourné par GET /api/v1/internal/me."""

    id = serializers.UUIDField(read_only=True)
    code = serializers.CharField(read_only=True, allow_null=True)
    name = serializers.CharField(read_only=True)


class InternalMeResponseSerializer(serializers.Serializer):
    """Payload de bootstrap SPA du back-office interne (GET /api/v1/internal/me)."""

    user = InternalMeUserSerializer(read_only=True)
    role = InternalMeRoleSerializer(read_only=True)
    permissions = serializers.ListField(
        child=serializers.CharField(read_only=True),
        read_only=True,
    )


class InternalSupportNoteCreateSerializer(serializers.Serializer):
    """Payload de création d'une note support interne append-only."""

    category = serializers.ChoiceField(
        choices=InternalSupportNoteCategory.choices,
        required=False,
        default=InternalSupportNoteCategory.GENERAL,
    )
    target_type = serializers.CharField(
        max_length=64,
        required=False,
        allow_blank=True,
        default="",
    )
    target_id = serializers.UUIDField(required=False, allow_null=True, default=None)
    body = serializers.CharField(max_length=2000, allow_blank=False)


class InternalSupportWebhookReplaySerializer(serializers.Serializer):
    """Payload de rejeu contrôlé d'une livraison webhook failed."""

    reason = serializers.CharField(max_length=500, allow_blank=False)


class InternalOverviewPeriodSerializer(serializers.Serializer):
    """Bornes UTC [from, to) et granularité de la vue d'ensemble."""

    from_utc = serializers.DateTimeField()
    to_utc = serializers.DateTimeField()
    granularity = serializers.CharField()

    def get_fields(self) -> dict[str, serializers.Field]:
        """Expose les clés JSON 'from' et 'to' conformément au contrat API."""
        fields = super().get_fields()
        fields["from"] = fields.pop("from_utc")
        fields["to"] = fields.pop("to_utc")
        return fields


class InternalOverviewResponseSerializer(serializers.Serializer):
    """Vue d'ensemble globale plateforme en UTC (montants facturation en chaîne Decimal)."""

    period = InternalOverviewPeriodSerializer()
    companies = serializers.DictField()
    applications = serializers.DictField()
    verifications = serializers.DictField()
    usage = serializers.DictField()
    webhooks = serializers.DictField()
    billing = serializers.DictField()


class InternalAdminApplicationItemSerializer(serializers.Serializer):
    """Représentation d'un dossier CompanyApplication en revue interne."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    company_name = serializers.CharField()
    company_slug = serializers.CharField()
    company_status = serializers.CharField()
    application_type = serializers.CharField()
    status = serializers.CharField()
    legal_name = serializers.CharField()
    registration_number = serializers.CharField()
    tax_id = serializers.CharField()
    registered_address = serializers.CharField()
    business_sector = serializers.CharField()
    contact_email = serializers.CharField()
    contact_phone = serializers.CharField()
    rejection_reason = serializers.CharField()
    submitted_at = serializers.DateTimeField(allow_null=True)
    reviewed_at = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


class InternalAdminApplicationListResponseSerializer(serializers.Serializer):
    """Liste paginée des dossiers CompanyApplication."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = InternalAdminApplicationItemSerializer(many=True)


class InternalAuditLogItemSerializer(serializers.Serializer):
    """Entrée globale d'AuditLog sans ip_address ni user_agent."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField(allow_null=True)
    actor_type = serializers.CharField()
    actor_user_id = serializers.UUIDField(allow_null=True)
    actor_api_key_id = serializers.UUIDField(allow_null=True)
    action = serializers.CharField()
    target_type = serializers.CharField()
    target_id = serializers.UUIDField(allow_null=True)
    outcome = serializers.CharField()
    metadata = serializers.DictField()
    request_id = serializers.CharField()
    created_at = serializers.DateTimeField()


class InternalAuditLogListResponseSerializer(serializers.Serializer):
    """Liste paginée d'événements AuditLog globaux."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = InternalAuditLogItemSerializer(many=True)


class InternalSupportNoteResponseSerializer(serializers.Serializer):
    """Représentation d'une note support interne append-only."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    author_user_id = serializers.UUIDField()
    author_role_code = serializers.CharField()
    category = serializers.CharField()
    target_type = serializers.CharField()
    target_id = serializers.UUIDField(allow_null=True)
    body = serializers.CharField()
    created_at = serializers.DateTimeField()


class InternalSupportNoteListResponseSerializer(serializers.Serializer):
    """Liste paginée des notes support d'une entreprise."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = InternalSupportNoteResponseSerializer(many=True)


class InternalSupportCompanyOverviewResponseSerializer(serializers.Serializer):
    """Fiche entreprise consolidée support (plan + compteurs factures sans montants)."""

    company = serializers.DictField()
    applications = serializers.DictField()
    resources = serializers.DictField()
    billing_summary = serializers.DictField()
    recent_notes = InternalSupportNoteResponseSerializer(many=True)


class InternalSupportVerificationResponseSerializer(serializers.Serializer):
    """Projection technique support d'une vérification (zéro CNI, zéro PII)."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    environment = serializers.CharField()
    api_key_id = serializers.UUIDField()
    mode = serializers.CharField()
    document_type = serializers.CharField()
    country = serializers.CharField()
    external_reference = serializers.CharField()
    status = serializers.CharField()
    comparison_result = serializers.CharField()
    field_verdicts = serializers.DictField()
    error_code = serializers.CharField()
    processing_attempts = serializers.IntegerField()
    document_count = serializers.IntegerField()
    processing_started_at = serializers.DateTimeField(allow_null=True)
    completed_at = serializers.DateTimeField(allow_null=True)
    failed_at = serializers.DateTimeField(allow_null=True)
    documents_purged_at = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()
    expires_at = serializers.DateTimeField()


class InternalSupportVerificationListResponseSerializer(serializers.Serializer):
    """Liste paginée des vérifications en vue support."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = InternalSupportVerificationResponseSerializer(many=True)


class InternalSupportUsageResponseSerializer(serializers.Serializer):
    """Projection support d'un UsageRecord sans PII ni prix."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    environment = serializers.CharField()
    verification_id = serializers.UUIDField()
    api_key_id = serializers.UUIDField()
    operation_type = serializers.CharField()
    document_type = serializers.CharField()
    country = serializers.CharField()
    verification_status = serializers.CharField()
    comparison_result = serializers.CharField()
    error_code = serializers.CharField()
    is_simulated = serializers.BooleanField()
    units = serializers.IntegerField()
    billing_status = serializers.CharField()
    occurred_at = serializers.DateTimeField()
    created_at = serializers.DateTimeField()


class InternalSupportUsageListResponseSerializer(serializers.Serializer):
    """Liste paginée des enregistrements UsageRecord en vue support."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = InternalSupportUsageResponseSerializer(many=True)


class InternalSupportWebhookDeliveryResponseSerializer(serializers.Serializer):
    """Projection support d'une livraison webhook (URL sans query string, zéro secret)."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    endpoint_id = serializers.UUIDField()
    endpoint_url = serializers.CharField()
    endpoint_is_active = serializers.BooleanField()
    endpoint_deleted = serializers.BooleanField()
    environment = serializers.CharField()
    event_id = serializers.UUIDField()
    event_type = serializers.CharField()
    verification_id = serializers.UUIDField(allow_null=True)
    status = serializers.CharField()
    attempt_count = serializers.IntegerField()
    max_attempts = serializers.IntegerField()
    next_retry_at = serializers.DateTimeField(allow_null=True)
    last_http_status = serializers.IntegerField(allow_null=True)
    last_error_code = serializers.CharField()
    last_duration_ms = serializers.IntegerField(allow_null=True)
    delivered_at = serializers.DateTimeField(allow_null=True)
    failed_at = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


class InternalSupportWebhookDeliveryListResponseSerializer(serializers.Serializer):
    """Liste paginée des livraisons webhook en vue support."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = InternalSupportWebhookDeliveryResponseSerializer(many=True)
