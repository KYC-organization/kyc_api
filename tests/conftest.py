"""Fixtures pytest partagées pour la suite de tests SikaID."""

from collections.abc import Iterator

import pytest
from rest_framework.test import APIClient

from apps.api_keys.services.seed import seed_api_key_scopes
from apps.companies.services.seed import seed_rbac_reference_data


@pytest.fixture
def api_client() -> APIClient:
    """Retourne une instance DRF APIClient non authentifiée."""
    return APIClient()


def _uses_transactional_db(request: pytest.FixtureRequest) -> bool:
    """Retourne True si le test demande une base Django transactionnelle (vidée)."""
    if "transactional_db" in request.fixturenames:
        return True
    marker = request.node.get_closest_marker("django_db")
    if marker is None:
        return False
    return bool(marker.kwargs.get("transaction", False) or (marker.args and marker.args[0]))


@pytest.fixture(autouse=True)
def ensure_rbac_reference_data_seeded(request: pytest.FixtureRequest) -> None:
    """Amorce les données RBAC et APIKeyScope au setup de chaque test transaction=True.

    Django vide les tables de la base à la fin d'un test transaction=True.
    Le réamorçage au setup (en plus des récepteurs du signal post_migrate) garantit
    la disponibilité permanente des PlatformPermission canoniques, des rôles internes
    protégés et des APIKeyScope.
    """
    if not _uses_transactional_db(request):
        return
    request.getfixturevalue("transactional_db")
    seed_rbac_reference_data()
    seed_api_key_scopes()


@pytest.fixture(autouse=True)
def flush_preauth_redis_db() -> Iterator[None]:
    """Vide la base Redis dédiée au pré-auth (/2) avant et après chaque test."""
    from apps.users.services.preauth import get_preauth_redis_client

    client = get_preauth_redis_client()
    client.flushdb()
    yield
    client.flushdb()
