import time

import pytest
import pytest_asyncio

from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    yield database
    await database.close()


@pytest.mark.asyncio
async def test_is_authorized_matches_active_target(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("example.com", "eng-1", "tester")

    allowed, row = await repo.is_authorized("https://example.com/path")

    assert allowed is True
    assert row["target"] == "example.com"


@pytest.mark.asyncio
async def test_is_authorized_rejects_unlisted_domain(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("example.com", "eng-1", "tester")

    allowed, row = await repo.is_authorized("https://evil.com/path")

    assert allowed is False
    assert row is None


@pytest.mark.asyncio
async def test_is_authorized_rejects_expired_target(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("example.com", "eng-1", "tester", expires_at=time.time() - 10)

    allowed, row = await repo.is_authorized("https://example.com")

    assert allowed is False


@pytest.mark.asyncio
async def test_is_authorized_rejects_revoked_target(db):
    repo = AuthorizedTargetsRepository(db)
    added = await repo.add_target("example.com", "eng-1", "tester")
    await repo.revoke_target(added["target_id"], "admin")

    allowed, row = await repo.is_authorized("https://example.com")

    assert allowed is False


@pytest.mark.asyncio
async def test_is_authorized_supports_wildcard_domain(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("*.example.com", "eng-1", "tester")

    allowed, row = await repo.is_authorized("https://api.example.com/v1")

    assert allowed is True


@pytest.mark.asyncio
async def test_is_authorized_returns_false_when_no_targets_configured(db):
    repo = AuthorizedTargetsRepository(db)

    allowed, row = await repo.is_authorized("https://example.com")

    assert allowed is False
    assert row is None


@pytest.mark.asyncio
async def test_is_network_authorized_matches_subnet_within_authorized_range(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("10.0.0.0/16", "eng-net-1", "tester")

    allowed, row = await repo.is_network_authorized("10.0.1.0/24")

    assert allowed is True
    assert row["target"] == "10.0.0.0/16"


@pytest.mark.asyncio
async def test_is_network_authorized_matches_bare_ip_within_authorized_range(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("192.168.1.0/24", "eng-net-1", "tester")

    allowed, row = await repo.is_network_authorized("192.168.1.42")

    assert allowed is True


@pytest.mark.asyncio
async def test_is_network_authorized_rejects_range_wider_than_authorized_scope(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("10.0.1.0/24", "eng-net-1", "tester")

    allowed, row = await repo.is_network_authorized("10.0.0.0/16")

    assert allowed is False
    assert row is None


@pytest.mark.asyncio
async def test_is_network_authorized_rejects_disjoint_range(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("10.0.0.0/24", "eng-net-1", "tester")

    allowed, row = await repo.is_network_authorized("192.168.1.0/24")

    assert allowed is False


@pytest.mark.asyncio
async def test_is_network_authorized_ignores_hostname_rows(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("example.com", "eng-1", "tester")

    allowed, row = await repo.is_network_authorized("10.0.0.0/24")

    assert allowed is False


@pytest.mark.asyncio
async def test_is_network_authorized_rejects_invalid_target(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.add_target("10.0.0.0/8", "eng-1", "tester")

    allowed, row = await repo.is_network_authorized("not-an-ip")

    assert allowed is False
    assert row is None
