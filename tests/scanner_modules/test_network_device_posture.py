"""
Tests for siorf.scanner_modules.p1_handlers.run_network_device_posture.

Boundaries mocked:
- get_database / AuthorizedTargetsRepository.is_network_authorized - never touches a real DB.
- ScannerModuleEngine._scan_network_device_posture - the pre-existing HTTP vendor-fingerprint
  check this handler now also runs (see p1_handlers.py's docstring for why); has its own
  coverage in engine-level tests, not re-verified here.
- _check_snmp_default_communities / _check_http_default_credentials - each has its own
  focused tests elsewhere; here we only exercise this handler's own gating/sequencing.
"""
import os
from unittest.mock import AsyncMock, patch

import pytest

from siorf.scanner_modules.p1_handlers import run_network_device_posture

_VENDOR_PATCH_TARGET = "siorf.scanner_modules.engine.ScannerModuleEngine._scan_network_device_posture"


@pytest.mark.asyncio
async def test_denies_unauthorized_target_before_any_network_io():
    with patch("siorf.api.dependencies.get_database", new=AsyncMock(return_value=object())):
        with patch(
            "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository.is_network_authorized",
            new=AsyncMock(return_value=(False, None)),
        ):
            with patch("siorf.scanner_modules.p1_handlers._check_snmp_default_communities") as mock_snmp:
                with patch(_VENDOR_PATCH_TARGET) as mock_vendor:
                    with pytest.raises(ValueError, match="target_not_authorized"):
                        await run_network_device_posture("10.0.1.1", {})
                    mock_snmp.assert_not_called()
                    mock_vendor.assert_not_called()


@pytest.mark.asyncio
async def test_snmp_check_runs_but_credential_check_skipped_when_kill_switch_off():
    with patch("siorf.api.dependencies.get_database", new=AsyncMock(return_value=object())):
        with patch(
            "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository.is_network_authorized",
            new=AsyncMock(return_value=(True, {"target": "10.0.1.0/24"})),
        ):
            with patch(_VENDOR_PATCH_TARGET, new=AsyncMock(return_value=[])):
                with patch(
                    "siorf.scanner_modules.p1_handlers._check_snmp_default_communities",
                    new=AsyncMock(return_value=[]),
                ) as mock_snmp:
                    with patch(
                        "siorf.scanner_modules.p1_handlers._check_http_default_credentials",
                        new=AsyncMock(return_value=[]),
                    ) as mock_http:
                        with patch.dict(os.environ, {"ROUTER_CREDENTIAL_AUDIT_ENABLED": "false"}, clear=False):
                            result = await run_network_device_posture("10.0.1.1", {})

                    mock_snmp.assert_called_once_with("10.0.1.1")
                    mock_http.assert_not_called()
                    assert result["execution_summary"]["credential_check_enabled"] is False


@pytest.mark.asyncio
async def test_credential_check_runs_when_kill_switch_on():
    with patch("siorf.api.dependencies.get_database", new=AsyncMock(return_value=object())):
        with patch(
            "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository.is_network_authorized",
            new=AsyncMock(return_value=(True, {"target": "10.0.1.0/24"})),
        ):
            with patch(_VENDOR_PATCH_TARGET, new=AsyncMock(return_value=[])):
                with patch(
                    "siorf.scanner_modules.p1_handlers._check_snmp_default_communities",
                    new=AsyncMock(return_value=[]),
                ):
                    with patch(
                        "siorf.scanner_modules.p1_handlers._check_http_default_credentials",
                        new=AsyncMock(return_value=[]),
                    ) as mock_http:
                        with patch.dict(os.environ, {"ROUTER_CREDENTIAL_AUDIT_ENABLED": "true"}, clear=False):
                            result = await run_network_device_posture("10.0.1.1", {})

                    mock_http.assert_called_once()
                    assert result["execution_summary"]["credential_check_enabled"] is True


@pytest.mark.asyncio
async def test_returns_config_required_finding_when_target_host_missing():
    result = await run_network_device_posture("", {})

    assert result["findings"][0]["id"] == "network-device-posture-config-required"


@pytest.mark.asyncio
async def test_aggregates_findings_from_vendor_snmp_and_http_checks():
    vendor_finding = {"id": "network-device-posture-management_surface_exposed", "severity": "medium"}
    snmp_finding = {"id": "network-device-posture-snmp-default-community-public", "severity": "high"}
    http_finding = {"id": "network-device-posture-default-http-credentials", "severity": "critical"}

    with patch("siorf.api.dependencies.get_database", new=AsyncMock(return_value=object())):
        with patch(
            "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository.is_network_authorized",
            new=AsyncMock(return_value=(True, {"target": "10.0.1.0/24"})),
        ):
            with patch(_VENDOR_PATCH_TARGET, new=AsyncMock(return_value=[vendor_finding])):
                with patch(
                    "siorf.scanner_modules.p1_handlers._check_snmp_default_communities",
                    new=AsyncMock(return_value=[snmp_finding]),
                ):
                    with patch(
                        "siorf.scanner_modules.p1_handlers._check_http_default_credentials",
                        new=AsyncMock(return_value=[http_finding]),
                    ):
                        with patch.dict(os.environ, {"ROUTER_CREDENTIAL_AUDIT_ENABLED": "true"}, clear=False):
                            result = await run_network_device_posture("10.0.1.1", {})

    ids = {f["id"] for f in result["findings"]}
    assert vendor_finding["id"] in ids
    assert snmp_finding["id"] in ids
    assert http_finding["id"] in ids


@pytest.mark.asyncio
async def test_vendor_fingerprint_check_runs_with_authorized_target_host_not_target():
    """Regression guard: the vendor-fingerprint call must use the resolved target_host,
    not the raw scanner-module `target` positional (which may be an idempotency label
    or empty when config.target_host is supplied instead)."""
    with patch("siorf.api.dependencies.get_database", new=AsyncMock(return_value=object())):
        with patch(
            "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository.is_network_authorized",
            new=AsyncMock(return_value=(True, {"target": "10.0.1.0/24"})),
        ):
            with patch(_VENDOR_PATCH_TARGET, new=AsyncMock(return_value=[])) as mock_vendor:
                with patch(
                    "siorf.scanner_modules.p1_handlers._check_snmp_default_communities",
                    new=AsyncMock(return_value=[]),
                ):
                    await run_network_device_posture("ignored-target-label", {"target_host": "10.0.1.5"})

    called_target = mock_vendor.call_args.args[1]
    assert called_target == "10.0.1.5"
