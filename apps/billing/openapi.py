"""Constructeurs de paramètres OpenAPI pour les endpoints de facturation."""

from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter

from apps.billing.models import InvoiceStatus

CLIENT_VISIBLE_INVOICE_STATUSES = [
    InvoiceStatus.ISSUED,
    InvoiceStatus.PARTIALLY_PAID,
    InvoiceStatus.PAID,
    InvoiceStatus.VOIDED,
]


def build_statement_parameters() -> list[OpenApiParameter]:
    """Paramètres de filtre UTC pour le relevé de facturation."""
    return [
        OpenApiParameter(
            name="from",
            type=OpenApiTypes.DATETIME,
            location=OpenApiParameter.QUERY,
            required=False,
            description="Borne de début UTC inclusive (défaut : now - 30 jours).",
        ),
        OpenApiParameter(
            name="to",
            type=OpenApiTypes.DATETIME,
            location=OpenApiParameter.QUERY,
            required=False,
            description="Borne de fin UTC exclusive (défaut : now).",
        ),
    ]


def build_invoice_list_parameters(*, internal: bool = False) -> list[OpenApiParameter]:
    """Paramètres de filtre et pagination pour les listes de factures."""
    params: list[OpenApiParameter] = []
    if internal:
        params.append(
            OpenApiParameter(
                name="company_id",
                type=OpenApiTypes.UUID,
                location=OpenApiParameter.QUERY,
                required=False,
                description="Filtre optionnel par entreprise.",
            )
        )
    params.extend(
        [
            OpenApiParameter(
                name="status",
                type=OpenApiTypes.STR,
                location=OpenApiParameter.QUERY,
                required=False,
                enum=InvoiceStatus.values if internal else CLIENT_VISIBLE_INVOICE_STATUSES,
                description="Filtre optionnel par statut de facture.",
            ),
            *build_statement_parameters(),
            OpenApiParameter(
                name="page",
                type=OpenApiTypes.INT,
                location=OpenApiParameter.QUERY,
                required=False,
                description="Numéro de page (défaut : 1).",
            ),
            OpenApiParameter(
                name="page_size",
                type=OpenApiTypes.INT,
                location=OpenApiParameter.QUERY,
                required=False,
                description="Taille de page (défaut : 25, max : 100).",
            ),
        ]
    )
    return params
