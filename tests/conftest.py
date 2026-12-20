"""Shared pytest fixtures for the SikaID test suite."""

from collections.abc import Iterator

import pytest
from rest_framework.test import APIClient

from apps.api_keys.services.seed import seed_api_key_scopes
from apps.companies.services.seed import seed_rbac_reference_data


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated DRF APIClient instance."""
    return APIClient()


def _uses_transactional_db(request: pytest.FixtureRequest) -> bool:
    """Return True when the test requests a transactional (flushed) Django database."""
    if "transactional_db" in request.fixturenames:
        return True
    marker = request.node.get_closest_marker("django_db")
    if marker is None:
        return False
    return bool(marker.kwargs.get("transaction", False) or (marker.args and marker.args[0]))


@pytest.fixture(autouse=True)
def ensure_rbac_reference_data_seeded(request: pytest.FixtureRequest) -> None:
    """Seed RBAC and APIKeyScope reference data at SETUP of every transaction=True test.

    Django flushes database tables at the teardown of a transaction=True test.
    Seeding at setup (in addition to the post_migrate signal receivers) guarantees
    canonical PlatformPermissions, protected internal Roles, and APIKeyScopes are
    always available.
    """
    if not _uses_transactional_db(request):
        return
    request.getfixturevalue("transactional_db")
    seed_rbac_reference_data()
    seed_api_key_scopes()


@pytest.fixture(autouse=True)
def flush_preauth_redis_db() -> Iterator[None]:
    """Clear the dedicated pre-auth Redis database (/2) before and after every test."""
    from apps.users.services.preauth import get_preauth_redis_client

    client = get_preauth_redis_client()
    client.flushdb()
    yield
    client.flushdb()
