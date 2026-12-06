"""S3 Object Lock backend against a REAL S3-compatible endpoint. Skipped unless EVIDENCE_TEST_S3_ENDPOINT is set (disposable server only: it creates a bucket).
Env: EVIDENCE_TEST_S3_ENDPOINT, EVIDENCE_TEST_S3_KEY, EVIDENCE_TEST_S3_SECRET."""
import os
import time
import uuid

import pytest

EP = os.getenv("EVIDENCE_TEST_S3_ENDPOINT")
if not EP:
    pytest.skip("set EVIDENCE_TEST_S3_ENDPOINT to a disposable S3-compatible server to run", allow_module_level=True)

import boto3  # noqa: E402
from botocore.client import Config  # noqa: E402

from siorf.campaigns.store import S3Store, StoreError, sha256_hex  # noqa: E402
from tests.campaigns.conftest import ADMIN  # noqa: E402,F401

pytestmark = pytest.mark.asyncio


@pytest.fixture(scope="module")
def client():
    c = boto3.client("s3", endpoint_url=EP, aws_access_key_id=os.getenv("EVIDENCE_TEST_S3_KEY", "admin"), aws_secret_access_key=os.getenv("EVIDENCE_TEST_S3_SECRET", "admin12345"),
                     region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 2}))
    return c


@pytest.fixture
def bucket(client):
    name = f"p4-{uuid.uuid4().hex[:10]}"
    client.create_bucket(Bucket=name, ObjectLockEnabledForBucket=True)
    return name


def test_object_lock_is_really_enforced_by_the_store(client, bucket):
    s3 = S3Store(client, bucket, "COMPLIANCE", prefix="evidence/")
    info = s3.verify_bucket()
    assert info["immutability_enforced"] is True, info
    data = b"locked evidence " + uuid.uuid4().bytes
    sha = sha256_hex(data)
    put = s3.put(sha, data, retain_until=time.time() + 25)
    assert put["lock_mode"] == "COMPLIANCE" and s3.get(put["key"]) == data
    head = client.head_object(Bucket=bucket, Key=put["key"])
    assert head["ObjectLockMode"] == "COMPLIANCE" and head["ObjectLockRetainUntilDate"]
    with pytest.raises(Exception):                                   # the STORAGE layer refuses deletion inside the retention period
        s3.delete(put["key"])
    assert s3.get(put["key"]) == data                                # ...and the bytes are still there
    assert s3.put(sha, data)["deduplicated"] is True
    with pytest.raises(StoreError):
        s3.put(sha, b"different bytes")


def test_bucket_without_object_lock_is_not_reported_as_immutable(client):
    name = f"p4-nolock-{uuid.uuid4().hex[:8]}"
    client.create_bucket(Bucket=name)
    assert S3Store(client, name).verify_bucket()["immutability_enforced"] is False


def test_delete_succeeds_after_retention_elapses(client, bucket):
    s3 = S3Store(client, bucket, "GOVERNANCE", prefix="evidence/")
    data = b"short lived " + uuid.uuid4().bytes
    sha = sha256_hex(data)
    put = s3.put(sha, data, retain_until=time.time() + 8)
    with pytest.raises(Exception):
        s3.delete(put["key"])
    time.sleep(10)
    s3.delete(put["key"])
    assert not s3.exists(put["key"])
