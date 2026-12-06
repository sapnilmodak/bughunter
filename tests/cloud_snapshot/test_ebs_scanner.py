"""
Tests for siorf.cloud_snapshot.ebs_scanner.EBSSnapshotScanner.

Uses botocore.stub.Stubber (the standard way to unit-test boto3 code
without real AWS credentials) - Stubber validates every call's parameters
and response shape against boto3's actual EBS service model, so this
genuinely verifies the API contract, not just this module's own
assumptions about it.
"""
import io

import boto3
import pytest
from botocore.response import StreamingBody
from botocore.stub import Stubber

from siorf.cloud_snapshot.ebs_scanner import EBSSnapshotScanner, sample_block_indices


def _client_and_stubber():
    client = boto3.client("ebs", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
    return client, Stubber(client)


def _add_block_read(stubber, snapshot_id, index, token, payload):
    stubber.add_response(
        "list_snapshot_blocks",
        {"Blocks": [{"BlockIndex": index, "BlockToken": token}]},
        {"SnapshotId": snapshot_id, "StartingBlockIndex": index},
    )
    stubber.add_response(
        "get_snapshot_block",
        {"DataLength": len(payload), "BlockData": StreamingBody(io.BytesIO(payload), len(payload)),
         "Checksum": "x", "ChecksumAlgorithm": "SHA256"},
        {"SnapshotId": snapshot_id, "BlockIndex": index, "BlockToken": token},
    )


# --- sample_block_indices (pure) --------------------------------------------

def test_sample_block_indices_returns_everything_under_the_cap():
    assert set(sample_block_indices([5, 1, 3], max_scanned=10)) == {1, 3, 5}


def test_sample_block_indices_spreads_evenly_across_the_full_range():
    indices = list(range(1000))
    sampled = sample_block_indices(indices, max_scanned=10)

    assert len(sampled) == 10
    assert sampled[0] == 0
    assert sampled[-1] < 1000
    # spread, not clustered at the start
    assert sampled[-1] - sampled[0] > 500


def test_sample_block_indices_handles_zero_cap():
    assert sample_block_indices([1, 2, 3], max_scanned=0) == [1, 2, 3]


# --- scan_snapshot (Stubber-verified AWS interaction) -----------------------

@pytest.mark.asyncio
async def test_scan_snapshot_detects_secret_in_a_block():
    client, stubber = _client_and_stubber()
    scanner = EBSSnapshotScanner(config={"max_blocks_scanned": 5})
    scanner._get_client = lambda: client

    stubber.add_response(
        "list_snapshot_blocks",
        {"Blocks": [{"BlockIndex": 0, "BlockToken": "tok0"}], "BlockSize": 524288, "VolumeSize": 8},
        {"SnapshotId": "snap-123"},
    )
    _add_block_read(stubber, "snap-123", 0, "tok0", b"aws_access_key_id = AKI\x41ABCDEFGHIJKLMNOP\n")
    stubber.activate()

    result = await scanner.scan_snapshot("snap-123")

    stubber.assert_no_pending_responses()
    assert result["blocks_scanned"] == 1
    assert result["volume_size_gib"] == 8
    assert "aws_access_key_id" in result["secret_indicators"]
    assert result["secret_indicators"]["aws_access_key_id"] == [0]


@pytest.mark.asyncio
async def test_scan_snapshot_detects_eicar_malware_indicator():
    client, stubber = _client_and_stubber()
    scanner = EBSSnapshotScanner(config={"max_blocks_scanned": 5})
    scanner._get_client = lambda: client

    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    stubber.add_response(
        "list_snapshot_blocks",
        {"Blocks": [{"BlockIndex": 0, "BlockToken": "tok0"}], "BlockSize": 524288, "VolumeSize": 1},
        {"SnapshotId": "snap-999"},
    )
    _add_block_read(stubber, "snap-999", 0, "tok0", eicar)
    stubber.activate()

    result = await scanner.scan_snapshot("snap-999")

    stubber.assert_no_pending_responses()
    assert result["malware_indicators"]["eicar_test_file"] == [0]


@pytest.mark.asyncio
async def test_scan_snapshot_finds_nothing_on_clean_blocks():
    client, stubber = _client_and_stubber()
    scanner = EBSSnapshotScanner(config={"max_blocks_scanned": 5})
    scanner._get_client = lambda: client

    stubber.add_response(
        "list_snapshot_blocks",
        {"Blocks": [{"BlockIndex": 0, "BlockToken": "tok0"}], "BlockSize": 524288, "VolumeSize": 1},
        {"SnapshotId": "snap-clean"},
    )
    _add_block_read(stubber, "snap-clean", 0, "tok0", b"just some ordinary file bytes, nothing interesting")
    stubber.activate()

    result = await scanner.scan_snapshot("snap-clean")

    stubber.assert_no_pending_responses()
    assert result["malware_indicators"] == {}
    assert result["secret_indicators"] == {}


@pytest.mark.asyncio
async def test_scan_snapshot_respects_max_blocks_scanned_cap():
    client, stubber = _client_and_stubber()
    scanner = EBSSnapshotScanner(config={"max_blocks_scanned": 2})
    scanner._get_client = lambda: client

    stubber.add_response(
        "list_snapshot_blocks",
        {"Blocks": [{"BlockIndex": i, "BlockToken": f"tok{i}"} for i in range(10)],
         "BlockSize": 524288, "VolumeSize": 1},
        {"SnapshotId": "snap-big"},
    )
    # Only 2 blocks should actually be read, regardless of 10 being listed -
    # Stubber itself enforces this: any unexpected extra call fails the test.
    sampled = sample_block_indices(list(range(10)), max_scanned=2)
    for idx in sampled:
        _add_block_read(stubber, "snap-big", idx, f"tok{idx}", b"clean")
    stubber.activate()

    result = await scanner.scan_snapshot("snap-big")

    stubber.assert_no_pending_responses()
    assert result["blocks_available"] == 10
    assert result["blocks_scanned"] == 2


@pytest.mark.asyncio
async def test_scan_snapshot_paginates_block_listing():
    client, stubber = _client_and_stubber()
    scanner = EBSSnapshotScanner(config={"max_blocks_scanned": 0})  # scan none, just verify listing/pagination
    scanner._get_client = lambda: client

    stubber.add_response(
        "list_snapshot_blocks",
        {"Blocks": [{"BlockIndex": 0, "BlockToken": "t0"}], "BlockSize": 524288, "VolumeSize": 1, "NextToken": "page2"},
        {"SnapshotId": "snap-paged"},
    )
    stubber.add_response(
        "list_snapshot_blocks",
        {"Blocks": [{"BlockIndex": 1, "BlockToken": "t1"}], "BlockSize": 524288, "VolumeSize": 1},
        {"SnapshotId": "snap-paged", "NextToken": "page2"},
    )
    stubber.activate()

    result = await scanner.scan_snapshot("snap-paged")

    stubber.assert_no_pending_responses()
    assert result["blocks_available"] == 2


@pytest.mark.asyncio
async def test_scan_snapshot_skips_unreadable_block_without_failing_the_whole_scan():
    client, stubber = _client_and_stubber()
    scanner = EBSSnapshotScanner(config={"max_blocks_scanned": 5})
    scanner._get_client = lambda: client

    stubber.add_response(
        "list_snapshot_blocks",
        {"Blocks": [{"BlockIndex": 0, "BlockToken": "tok0"}, {"BlockIndex": 1, "BlockToken": "tok1"}],
         "BlockSize": 524288, "VolumeSize": 1},
        {"SnapshotId": "snap-mixed"},
    )
    # Block 0's re-list call errors out (simulating a transient failure)
    stubber.add_client_error("list_snapshot_blocks", service_error_code="InternalServerError")
    _add_block_read(stubber, "snap-mixed", 1, "tok1", b"clean data")
    stubber.activate()

    result = await scanner.scan_snapshot("snap-mixed")

    stubber.assert_no_pending_responses()
    assert result["blocks_scanned"] == 1  # block 0 skipped, block 1 still scanned
