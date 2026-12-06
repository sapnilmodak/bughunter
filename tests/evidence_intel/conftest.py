"""Phase 4E fixtures: re-use the Phase 4A fixtures (templated SQLite DB, fake clock, CampaignService with throw-away CA/store/signer)."""
import os

os.environ.setdefault("REDTEAM_ALLOW_LOOPBACK_ENDPOINTS", "true")

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402

from tests.campaigns.conftest import *  # noqa: F401,F403,E402
from tests.campaigns.conftest import ADMIN, ADMIN2, LEAD, OP, APPR1, OBS, OUT, make_active  # noqa: F401,E402

from tests.validation.conftest import pubkey, vs, world as validation_world  # noqa: E402,F401  (signed-module fixtures for the end-to-end test)
from siorf.campaigns import chain  # noqa: E402
from siorf.evidence_intel.anchor import DirAnchor, NullAnchor  # noqa: E402
from siorf.evidence_intel.service import EvidenceIntelService  # noqa: E402

EP = os.getenv("EVIDENCE_TEST_S3_ENDPOINT")
real = pytest.mark.skipif(not EP, reason="set EVIDENCE_TEST_S3_ENDPOINT to a disposable S3-compatible server")


async def add_root_user(db):
    """Export jobs are built with the requester's CURRENT account rights, so the platform admin used by the tests needs a users row, as every real requester has."""
    await db.execute("INSERT OR IGNORE INTO users (user_id,username,password_hash,role,active,metadata,created_at,updated_at) VALUES ('root','root','x','admin',1,'{}',1.0,1.0)")


@pytest_asyncio.fixture
async def ei(svc, tmp_path):
    e = EvidenceIntelService(svc, DirAnchor(str(tmp_path / "anchor")))
    await e.ensure_schema()
    await add_root_user(svc.db)
    return e


@pytest_asyncio.fixture
async def ei_noanchor(svc):
    e = EvidenceIntelService(svc, NullAnchor())
    await e.ensure_schema()
    await add_root_user(svc.db)
    return e


@pytest.fixture
def s3client():
    import boto3
    from botocore.client import Config
    return boto3.client("s3", endpoint_url=EP, aws_access_key_id=os.getenv("EVIDENCE_TEST_S3_KEY", "admin"), aws_secret_access_key=os.getenv("EVIDENCE_TEST_S3_SECRET", "admin12345"),
                        region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))


@pytest.fixture
def bucket(s3client):
    import uuid
    name = f"ei-{uuid.uuid4().hex[:12]}"
    s3client.create_bucket(Bucket=name, ObjectLockEnabledForBucket=True)
    return name


async def drop_triggers(db, *tables):
    """Simulate a privileged attacker: the application's DB triggers are removed first (this is exactly the capability the external anchor must survive)."""
    for t in tables:
        for op in ("update", "delete"):
            for pre in ("cg", "ei", "vm", "ro"):
                await db.execute(f"DROP TRIGGER IF EXISTS {t}_no_{op}")


async def rewrite_custody_chain(db, ws, mutate):
    """Rewrite the custody chain consistently: change one row, then recompute prev_hash/entry_hash of EVERY row so chain.verify() still passes."""
    rows = await db.fetchall("SELECT * FROM cg_custody WHERE workspace_id=? ORDER BY seq", (ws,))
    prev = None
    for r in rows:
        r = dict(r)
        mutate(r)
        h = chain.link_hash(prev, "workspace_id", ws, r["seq"], {k: r.get(k) for k in chain.CUSTODY_HASHED})
        await db.execute("UPDATE cg_custody SET detail=?, actor=?, prev_hash=?, entry_hash=? WHERE workspace_id=? AND seq=?", (r["detail"], r["actor"], prev, h, ws, r["seq"]))
        prev = h
