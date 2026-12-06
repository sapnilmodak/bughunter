"""
Tests for siorf.scanner_modules.p3_handlers.run_cloud_snapshot_scan - the
handler's own gating/wiring. EBSSnapshotScanner's AWS interaction has its
own Stubber-verified coverage in tests/cloud_snapshot/test_ebs_scanner.py;
here we only exercise this handler's sequencing.
"""
import os
from unittest.mock import AsyncMock, patch

import pytest

from siorf.scanner_modules.p3_handlers import run_cloud_snapshot_scan


def _finding_ids(result):
    return {f["id"] for f in result["findings"]}


@pytest.mark.asyncio
async def test_disabled_by_default_without_touching_aws():
    with patch("siorf.cloud_snapshot.EBSSnapshotScanner") as mock_scanner_cls:
        with patch.dict(os.environ, {"CLOUD_SNAPSHOT_SCAN_ENABLED": "false"}, clear=False):
            result = await run_cloud_snapshot_scan("snap-123", {})

    assert "cloud-snapshot-scan-disabled" in _finding_ids(result)
    mock_scanner_cls.assert_not_called()


@pytest.mark.asyncio
async def test_requires_snapshot_id_when_enabled():
    with patch.dict(os.environ, {"CLOUD_SNAPSHOT_SCAN_ENABLED": "true"}, clear=False):
        result = await run_cloud_snapshot_scan("", {})

    assert "cloud-snapshot-scan-config-required" in _finding_ids(result)


@pytest.mark.asyncio
async def test_scan_failure_reports_finding_not_exception():
    with patch(
        "siorf.cloud_snapshot.EBSSnapshotScanner.scan_snapshot",
        new=AsyncMock(side_effect=Exception("AccessDenied")),
    ):
        with patch.dict(os.environ, {"CLOUD_SNAPSHOT_SCAN_ENABLED": "true"}, clear=False):
            result = await run_cloud_snapshot_scan("snap-123", {})

    assert "cloud-snapshot-scan-scan-failed" in _finding_ids(result)


@pytest.mark.asyncio
async def test_reports_malware_and_secret_findings_from_scan_result():
    fake_scan_result = {
        "snapshot_id": "snap-123",
        "volume_size_gib": 8,
        "block_size_bytes": 524288,
        "blocks_available": 100,
        "blocks_scanned": 20,
        "malware_indicators": {"eicar_test_file": [3, 7]},
        "secret_indicators": {"aws_access_key_id": [12]},
    }

    with patch(
        "siorf.cloud_snapshot.EBSSnapshotScanner.scan_snapshot",
        new=AsyncMock(return_value=fake_scan_result),
    ):
        with patch.dict(os.environ, {"CLOUD_SNAPSHOT_SCAN_ENABLED": "true"}, clear=False):
            result = await run_cloud_snapshot_scan("snap-123", {})

    ids = _finding_ids(result)
    assert "cloud-snapshot-scan-malware-eicar_test_file" in ids
    assert "cloud-snapshot-scan-secret-aws_access_key_id" in ids
    malware_finding = next(f for f in result["findings"] if f["id"].endswith("malware-eicar_test_file"))
    assert malware_finding["severity"] == "critical"
    assert result["execution_summary"]["blocks_scanned"] == 20


@pytest.mark.asyncio
async def test_reports_clean_finding_when_scan_finds_nothing():
    fake_scan_result = {
        "snapshot_id": "snap-clean", "volume_size_gib": 1, "block_size_bytes": 524288,
        "blocks_available": 10, "blocks_scanned": 10, "malware_indicators": {}, "secret_indicators": {},
    }

    with patch(
        "siorf.cloud_snapshot.EBSSnapshotScanner.scan_snapshot",
        new=AsyncMock(return_value=fake_scan_result),
    ):
        with patch.dict(os.environ, {"CLOUD_SNAPSHOT_SCAN_ENABLED": "true"}, clear=False):
            result = await run_cloud_snapshot_scan("snap-clean", {})

    assert "cloud-snapshot-scan-no-issues-found" in _finding_ids(result)


@pytest.mark.asyncio
async def test_uses_config_snapshot_id_over_target():
    fake_scan_result = {
        "snapshot_id": "snap-from-config", "volume_size_gib": 1, "block_size_bytes": 524288,
        "blocks_available": 1, "blocks_scanned": 1, "malware_indicators": {}, "secret_indicators": {},
    }

    with patch(
        "siorf.cloud_snapshot.EBSSnapshotScanner.scan_snapshot",
        new=AsyncMock(return_value=fake_scan_result),
    ) as mock_scan:
        with patch.dict(os.environ, {"CLOUD_SNAPSHOT_SCAN_ENABLED": "true"}, clear=False):
            await run_cloud_snapshot_scan("ignored-target", {"snapshot_id": "snap-from-config"})

    mock_scan.assert_called_once_with("snap-from-config")
