"""Façade ré-exportant les services support modulaires de apps.internal_admin."""

from apps.internal_admin.services.support_diagnostics import (
    SupportUsageFilters,
    SupportVerificationFilters,
    get_support_verification_detail,
    list_support_usage_records,
    list_support_verifications,
    parse_support_usage_filters,
    parse_support_verification_filters,
    serialize_support_usage_record,
    serialize_support_verification,
)
from apps.internal_admin.services.support_overview import (
    MAX_SUPPORT_NOTE_BODY_LENGTH,
    create_support_note,
    get_support_company_overview,
    list_support_notes,
    serialize_support_note,
)
from apps.internal_admin.services.support_webhooks import (
    MAX_SUPPORT_REPLAY_REASON_LENGTH,
    SupportWebhookDeliveryFilters,
    get_support_webhook_delivery_detail,
    list_support_webhook_deliveries,
    parse_support_webhook_filters,
    replay_failed_webhook_delivery,
    serialize_support_webhook_delivery,
)

__all__ = [
    "MAX_SUPPORT_NOTE_BODY_LENGTH",
    "MAX_SUPPORT_REPLAY_REASON_LENGTH",
    "SupportUsageFilters",
    "SupportVerificationFilters",
    "SupportWebhookDeliveryFilters",
    "create_support_note",
    "get_support_company_overview",
    "get_support_verification_detail",
    "get_support_webhook_delivery_detail",
    "list_support_notes",
    "list_support_usage_records",
    "list_support_verifications",
    "list_support_webhook_deliveries",
    "parse_support_usage_filters",
    "parse_support_verification_filters",
    "parse_support_webhook_filters",
    "replay_failed_webhook_delivery",
    "serialize_support_note",
    "serialize_support_usage_record",
    "serialize_support_verification",
    "serialize_support_webhook_delivery",
]
