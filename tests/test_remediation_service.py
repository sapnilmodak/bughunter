"""
Regression-style test (same class of bug as
test_network_discovery_service_persistence.py): RemediationService must
persist against a fresh SQLite DB with no prior `alembic upgrade head` run,
since it's a brand-new table with its own alembic migration
(023_add_remediation_attempts.py) that isn't in database.py's hardcoded
_init_schema(). Verified directly here rather than assumed, learning from
that earlier bug.
"""
import pytest
import pytest_asyncio

from siorf.api.services.remediation_service import RemediationService
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    yield database
    await database.close()


@pytest.mark.asyncio
async def test_create_and_get_attempt_works_against_a_fresh_database(db):
    service = RemediationService(db)

    attempt_id = await service.create_attempt(
        finding_id="f1", scan_id="s1", github_owner="acme", github_repo="app",
        file_path="src/db.py", status="succeeded", pr_url="https://github.com/acme/app/pull/1",
        pr_number=1, branch="siorf-fix/f1", explanation="fixed sqli", created_by="admin",
    )

    row = await service.get_attempt(attempt_id)

    assert row is not None
    assert row["status"] == "succeeded"
    assert row["pr_url"] == "https://github.com/acme/app/pull/1"
    assert row["file_path"] == "src/db.py"


@pytest.mark.asyncio
async def test_list_attempts_filters_by_finding_id_and_status(db):
    service = RemediationService(db)
    await service.create_attempt(
        finding_id="f1", scan_id=None, github_owner="acme", github_repo="app",
        file_path="a.py", status="succeeded",
    )
    await service.create_attempt(
        finding_id="f1", scan_id=None, github_owner="acme", github_repo="app",
        file_path="b.py", status="failed", error="boom",
    )
    await service.create_attempt(
        finding_id="f2", scan_id=None, github_owner="acme", github_repo="app",
        file_path="c.py", status="succeeded",
    )

    by_finding = await service.list_attempts(finding_id="f1")
    assert len(by_finding) == 2

    by_status = await service.list_attempts(finding_id="f1", status="failed")
    assert len(by_status) == 1
    assert by_status[0]["file_path"] == "b.py"


@pytest.mark.asyncio
async def test_get_attempt_returns_none_when_missing(db):
    service = RemediationService(db)

    assert await service.get_attempt("does-not-exist") is None


@pytest.mark.asyncio
async def test_create_attempt_never_persists_a_github_token_field(db):
    """The service's create_attempt signature has no token parameter at all -
    this test just documents/locks that contract so a future edit doesn't
    accidentally add one."""
    import inspect

    signature = inspect.signature(RemediationService.create_attempt)
    assert "github_token" not in signature.parameters
    assert "token" not in signature.parameters
