"""Pagination bornée pour les listes d'endpoints et de livraisons webhook."""

from rest_framework.pagination import PageNumberPagination


class WebhookPagination(PageNumberPagination):
    """Pagination par numéro de page avec plafond strict sur page_size."""

    page_size = 20
    page_size_query_param = "page_size"
    max_page_size = 100
