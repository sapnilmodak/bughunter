"""
Tests for siorf.scanner_modules.engine.ScannerModuleEngine's
credentialed-infrastructure package-inventory parsing and CVE-matching
logic (added on top of the pre-existing SSH/SMB/hotfix/config checks).
"""
from unittest.mock import AsyncMock, patch

import pytest

from siorf.scanner_modules import get_scanner_module
from siorf.scanner_modules.engine import ScannerModuleEngine


def _finding_ids(findings):
    return {f["id"] for f in findings}


# --- _parse_package_inventory (dpkg -l / rpm -qa / generic) ---------------

def test_parse_package_inventory_handles_dpkg_l_output():
    engine = ScannerModuleEngine()
    content = (
        "Desired=Unknown/Install/Remove/Purge/Hold\n"
        "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
        "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
        "||/ Name           Version      Architecture Description\n"
        "+++-==============-============-============-=================================\n"
        "ii  bash           5.1-6ubuntu1 amd64        GNU Bourne Again SHell\n"
        "ii  libc6:amd64    2.35-0ubuntu3 amd64       GNU C Library\n"
        "rc  old-package    1.0-1        amd64        removed but config remains\n"
    )

    packages = engine._parse_package_inventory(content)

    by_name = {p["name"]: p["version"] for p in packages}
    assert by_name["bash"] == "5.1-6ubuntu1"
    assert by_name["libc6"] == "2.35-0ubuntu3"  # :amd64 multiarch suffix stripped
    assert by_name["old-package"] == "1.0-1"
    # header/legend/separator lines must never be misparsed as a package
    assert "Desired=Unknown/Install/Remove/Purge/Hold" not in by_name
    assert "|" not in by_name


def test_parse_package_inventory_handles_rpm_qa_nvr_output():
    engine = ScannerModuleEngine()
    content = "openssl-1.1.1k-5.el8.x86_64\nbash-4.4.20-4.el8_6.x86_64\n"

    packages = engine._parse_package_inventory(content)

    by_name = {p["name"]: p["version"] for p in packages}
    assert by_name["openssl"] == "1.1.1k"
    assert by_name["bash"] == "4.4.20"


def test_parse_package_inventory_falls_back_to_generic_name_version_pairs():
    engine = ScannerModuleEngine()
    content = "requests=2.31.0\nflask 2.3.2\n"

    packages = engine._parse_package_inventory(content)

    by_name = {p["name"]: p["version"] for p in packages}
    assert by_name["requests"] == "2.31.0"
    assert by_name["flask"] == "2.3.2"


# --- _infer_osv_ecosystem ---------------------------------------------------

def test_infer_osv_ecosystem_prefers_explicit_config_override():
    engine = ScannerModuleEngine()
    assert engine._infer_osv_ecosystem({"id": "ubuntu"}, {"package_ecosystem": "Alpine"}) == "Alpine"


def test_infer_osv_ecosystem_maps_known_distro_ids():
    engine = ScannerModuleEngine()
    assert engine._infer_osv_ecosystem({"id": "ubuntu"}, {}) == "Ubuntu"
    assert engine._infer_osv_ecosystem({"id": "debian"}, {}) == "Debian"
    assert engine._infer_osv_ecosystem({"id": "alpine"}, {}) == "Alpine"


def test_infer_osv_ecosystem_returns_none_for_unsupported_or_missing_distro():
    engine = ScannerModuleEngine()
    assert engine._infer_osv_ecosystem({"id": "rhel"}, {}) is None
    assert engine._infer_osv_ecosystem({}, {}) is None


# --- _match_packages_to_cves ------------------------------------------------

@pytest.mark.asyncio
async def test_match_packages_to_cves_skips_when_ecosystem_unknown():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    findings = await engine._match_packages_to_cves(
        module, "10.0.1.1", [{"name": "openssl", "version": "1.0.1"}], os_info={}, config={},
    )

    assert _finding_ids(findings) == {"credentialed-infrastructure-package_cve_match_skipped"}


@pytest.mark.asyncio
async def test_match_packages_to_cves_reports_real_matches_from_osv():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")
    packages = [{"name": "openssl", "version": "1.1.1k"}]

    with patch("siorf.sca.osv_client.OSVClient.query_batch", new=AsyncMock(return_value=({0: ["OSV-2023-1"]}, 0))):
        with patch(
            "siorf.sca.osv_client.OSVClient.get_vuln_details_bulk",
            new=AsyncMock(return_value={
                "OSV-2023-1": {
                    "summary": "Buffer overflow in OpenSSL",
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                    "references": [{"url": "https://example.com/advisory"}],
                }
            }),
        ):
            with patch("siorf.sca.osv_client.OSVClient.close", new=AsyncMock()):
                findings = await engine._match_packages_to_cves(
                    module, "10.0.1.1", packages, os_info={"id": "ubuntu"}, config={},
                )

    ids = _finding_ids(findings)
    assert any(fid.startswith("credentialed-infrastructure-package_cve_") and "match" not in fid for fid in ids)
    assert "credentialed-infrastructure-package_cve_match_summary" in ids
    vuln_finding = next(f for f in findings if f["evidence"].get("vulnerability_id") == "OSV-2023-1")
    assert vuln_finding["severity"] == "critical"  # CVSS 9.8 for that vector
    assert vuln_finding["evidence"]["package"] == "openssl"


@pytest.mark.asyncio
async def test_match_packages_to_cves_reports_clean_when_no_matches():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")
    packages = [{"name": "openssl", "version": "3.0.9"}]

    with patch("siorf.sca.osv_client.OSVClient.query_batch", new=AsyncMock(return_value=({}, 0))):
        with patch("siorf.sca.osv_client.OSVClient.close", new=AsyncMock()):
            findings = await engine._match_packages_to_cves(
                module, "10.0.1.1", packages, os_info={"id": "debian"}, config={},
            )

    assert _finding_ids(findings) == {"credentialed-infrastructure-package_cve_match_clean"}


# --- SMB signing check integration ------------------------------------------

@pytest.mark.asyncio
async def test_flags_smb_signing_not_required_when_smb_port_open():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    with patch.object(engine, "_tcp_banner", side_effect=[(False, "", "refused"), (True, "", None)]):
        with patch("siorf.scanner_modules._smb_signing.check_smb_signing", new=AsyncMock(return_value=False)):
            with patch.object(engine, "_optional_command", new=AsyncMock(return_value=None)):
                findings = await engine._scan_credentialed_infrastructure(module, "10.0.1.1", {"target_host": "10.0.1.1"})

    assert "credentialed-infrastructure-smb_signing_not_required" in _finding_ids(findings)


@pytest.mark.asyncio
async def test_no_smb_signing_finding_when_signing_is_required():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")

    with patch.object(engine, "_tcp_banner", side_effect=[(False, "", "refused"), (True, "", None)]):
        with patch("siorf.scanner_modules._smb_signing.check_smb_signing", new=AsyncMock(return_value=True)):
            with patch.object(engine, "_optional_command", new=AsyncMock(return_value=None)):
                findings = await engine._scan_credentialed_infrastructure(module, "10.0.1.1", {"target_host": "10.0.1.1"})

    assert "credentialed-infrastructure-smb_signing_not_required" not in _finding_ids(findings)


@pytest.mark.asyncio
async def test_match_packages_to_cves_respects_package_limit():
    engine = ScannerModuleEngine()
    module = get_scanner_module("credentialed-infrastructure")
    packages = [{"name": f"pkg{i}", "version": "1.0"} for i in range(400)]

    with patch("siorf.sca.osv_client.OSVClient.query_batch", new=AsyncMock(return_value=({}, 0))) as mock_query:
        with patch("siorf.sca.osv_client.OSVClient.close", new=AsyncMock()):
            await engine._match_packages_to_cves(module, "10.0.1.1", packages, os_info={"id": "ubuntu"}, config={})

    queried_deps = mock_query.call_args.args[0]
    assert len(queried_deps) == engine._PACKAGE_CVE_MATCH_LIMIT
