"""Pagination bornée partagée par les listes du Dashboard client."""

from rest_framework.pagination import PageNumberPagination


class DashboardPagination(PageNumberPagination):
    """Pagination par numéro de page avec plafond strict sur page_size."""

    page_size = 20
    page_size_query_param = "page_size"
    max_page_size = 100
