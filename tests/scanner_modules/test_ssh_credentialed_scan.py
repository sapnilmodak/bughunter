"""
Tests for the live-SSH-credential paths added to
ScannerModuleEngine._scan_credentialed_infrastructure: explicit-credential
evidence collection (CREDENTIALED_SSH_COLLECTION_ENABLED) and default-
credential guessing (SSH_CREDENTIAL_AUDIT_ENABLED) - both gated on
authorized_targets before touching anything.
"""
import os
from unittest.mock import AsyncMock, patch

import pytest

from siorf.scanner_modules import get_scanner_module
from siorf.scanner_modules.engine import ScannerModuleEngine


def _finding_ids(findings):
    return {f["id"] for f in findings}


def _patch_common(engine, authorized: bool):
    """Patches the boundaries every test in this file needs: SSH/SMB TCP reachability,
    authorization, SMB signing, and the optional-command (nmap) probe."""
    return [
        patch.object(engine, "_tcp_banner", side_effect=[(True, "SSH-2.0-OpenSSH_9.2", None), (False, "", "refused")]),
        patch.object(engine, "_is_network_authorized", new=AsyncMock(return_value=authorized)),
        patch.object(engine, "_optional_command", new=AsyncMock(return_value=None)),
    ]


@pytest.mark.asyncio
async def test_default_credential_check_skipped_when_target_not_authorized():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    patches = _patch_common(engine, authorized=False)
    with patches[0], patches[1], patches[2]:
        with patch(
            "siorf.scanner_modules._ssh_default_creds.check_ssh_default_credentials"
        ) as mock_check:
            with patch.dict(os.environ, {"SSH_CREDENTIAL_AUDIT_ENABLED": "true"}, clear=False):
                findings = await engine._scan_credentialed_infrastructure(module, "10.0.1.1", {"target_host": "10.0.1.1"})

    mock_check.assert_not_called()
    assert "credentialed-infrastructure-ssh_active_check_not_authorized" in _finding_ids(findings)


@pytest.mark.asyncio
async def test_default_credential_check_skipped_when_kill_switch_off():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    patches = _patch_common(engine, authorized=True)
    with patches[0], patches[1], patches[2]:
        with patch(
            "siorf.scanner_modules._ssh_default_creds.check_ssh_default_credentials"
        ) as mock_check:
            with patch.dict(os.environ, {"SSH_CREDENTIAL_AUDIT_ENABLED": "false"}, clear=False):
                await engine._scan_credentialed_infrastructure(module, "10.0.1.1", {"target_host": "10.0.1.1"})

    mock_check.assert_not_called()


@pytest.mark.asyncio
async def test_default_credential_check_flags_accepted_credentials():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    patches = _patch_common(engine, authorized=True)
    with patches[0], patches[1], patches[2]:
        with patch(
            "siorf.scanner_modules._ssh_default_creds.check_ssh_default_credentials",
            new=AsyncMock(return_value={"username": "root", "password": "root"}),
        ):
            with patch.dict(os.environ, {"SSH_CREDENTIAL_AUDIT_ENABLED": "true"}, clear=False):
                findings = await engine._scan_credentialed_infrastructure(module, "10.0.1.1", {"target_host": "10.0.1.1"})

    finding = next(f for f in findings if f["id"] == "credentialed-infrastructure-ssh_default_credentials_accepted")
    assert finding["severity"] == "critical"
    assert finding["evidence"]["username"] == "root"
    assert "password" not in finding["evidence"]  # never echo the guessed password back


@pytest.mark.asyncio
async def test_default_credential_guessing_skipped_when_explicit_creds_given():
    """If the caller already gave us real credentials, never fall back to guessing defaults."""
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    patches = _patch_common(engine, authorized=True)
    with patches[0], patches[1], patches[2]:
        with patch("siorf.scanner_modules._ssh_default_creds.check_ssh_default_credentials") as mock_default:
            with patch(
                "siorf.scanner_modules._ssh_collector.collect_ssh_evidence",
                new=AsyncMock(return_value=None),
            ):
                with patch.dict(
                    os.environ,
                    {"SSH_CREDENTIAL_AUDIT_ENABLED": "true", "CREDENTIALED_SSH_COLLECTION_ENABLED": "true"},
                    clear=False,
                ):
                    await engine._scan_credentialed_infrastructure(
                        module, "10.0.1.1",
                        {"target_host": "10.0.1.1", "ssh_username": "svc", "ssh_password": "realpass"},
                    )

    mock_default.assert_not_called()


@pytest.mark.asyncio
async def test_live_collection_skipped_when_kill_switch_off_even_with_credentials():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    patches = _patch_common(engine, authorized=True)
    with patches[0], patches[1], patches[2]:
        with patch("siorf.scanner_modules._ssh_collector.collect_ssh_evidence") as mock_collect:
            with patch.dict(os.environ, {"CREDENTIALED_SSH_COLLECTION_ENABLED": "false"}, clear=False):
                await engine._scan_credentialed_infrastructure(
                    module, "10.0.1.1",
                    {"target_host": "10.0.1.1", "ssh_username": "svc", "ssh_password": "realpass"},
                )

    mock_collect.assert_not_called()


@pytest.mark.asyncio
async def test_live_collection_feeds_collected_evidence_into_cve_matching_pipeline():
    """Collected package_inventory_content must flow through the same
    parse + OSV.dev CVE-match path pasted-in evidence already uses."""
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")
    collected_evidence = {
        "os_release_content": 'ID=ubuntu\nVERSION_ID="22.04"\n',
        "package_inventory_content": "openssl-1.1.1k-5.el8.x86_64\n",
        "ssh_config_content": "",
    }

    patches = _patch_common(engine, authorized=True)
    with patches[0], patches[1], patches[2]:
        with patch(
            "siorf.scanner_modules._ssh_collector.collect_ssh_evidence",
            new=AsyncMock(return_value=collected_evidence),
        ):
            with patch.object(
                engine, "_match_packages_to_cves", new=AsyncMock(return_value=[])
            ) as mock_match:
                with patch.dict(os.environ, {"CREDENTIALED_SSH_COLLECTION_ENABLED": "true"}, clear=False):
                    findings = await engine._scan_credentialed_infrastructure(
                        module, "10.0.1.1",
                        {"target_host": "10.0.1.1", "ssh_username": "svc", "ssh_password": "realpass"},
                    )

    assert "credentialed-infrastructure-ssh_credentialed_collection" in _finding_ids(findings)
    mock_match.assert_called_once()
    passed_packages = mock_match.call_args.args[2]
    assert passed_packages == [{"name": "openssl", "version": "1.1.1k"}]


@pytest.mark.asyncio
async def test_live_collection_failure_reports_finding_not_exception():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    patches = _patch_common(engine, authorized=True)
    with patches[0], patches[1], patches[2]:
        with patch(
            "siorf.scanner_modules._ssh_collector.collect_ssh_evidence",
            new=AsyncMock(return_value=None),
        ):
            with patch.dict(os.environ, {"CREDENTIALED_SSH_COLLECTION_ENABLED": "true"}, clear=False):
                findings = await engine._scan_credentialed_infrastructure(
                    module, "10.0.1.1",
                    {"target_host": "10.0.1.1", "ssh_username": "svc", "ssh_password": "wrongpass"},
                )

    assert "credentialed-infrastructure-ssh_credentialed_collection_failed" in _finding_ids(findings)
