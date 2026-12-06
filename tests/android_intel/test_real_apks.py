"""
Acceptance tests on APKs compiled by aapt2 and signed by apksigner
(fixtures/build.sh).
"""

import asyncio
import re
from functools import lru_cache
from pathlib import Path

import pytest

from siorf.android_intel import analyze_apk
from siorf.android_intel.axml import parse_axml
from siorf.android_intel.safezip import SafeApk
from siorf.binary_analysis.parsers.apk_parser import APKParser
from siorf.binary_analysis.static_analyzer.vulnerability_scanner import VulnerabilityScanner
from siorf.mobile import MobileEngine

FIXTURES = Path(__file__).parent / "fixtures"


def data(name):
    return (FIXTURES / f"{name}.apk").read_bytes()


@lru_cache(maxsize=None)
def report(name):
    return analyze_apk(data(name))


def component(name, short):
    return next(c for c in report(name)["components"] if c["name"].endswith("." + short))


def findings(name, rule_id):
    return [f for f in report(name)["findings"] if f["rule_id"] == rule_id]


def test_identity_metadata_is_read_from_the_manifest():
    manifest = report("insecure")["manifest"]
    assert (manifest["package"], manifest["version_name"], manifest["version_code"]) == \
        ("com.example.insecure", "2.5.1", 42)
    assert (manifest["min_sdk"], manifest["target_sdk"]) == (16, 30)
    # A version name that looks like a dotted identifier must not become the package.
    assert report("secure")["manifest"]["package"] == "com.example.secure"
    assert report("secure")["manifest"]["version_name"] == "1.0.0"
    assert report("insecure")["duration_ms"] > 0


def test_attribute_values_match_aapt2_dump():
    """aapt2's own decoder is the oracle for names and boolean/integer values."""
    root = parse_axml(SafeApk(data("insecure")).read("AndroidManifest.xml"))
    ours = []

    def walk(element):
        for attribute in element.attributes:
            if attribute.value_type in (0x03, 0x12):
                ours.append((element.name, attribute.name, attribute.raw))
        for child in element.children:
            walk(child)

    walk(root)
    expected, element = [], ""
    for line in (FIXTURES / "insecure.xmltree.txt").read_text().splitlines():
        if match := re.match(r"\s*E: (\S+)", line):
            element = match.group(1)
        elif match := re.match(r'\s*A: (?:http://\S+:)?(\w+)(?:\(0x\w+\))?=(?:"(.*?)"(?: \(Raw.*)?|(true|false))\s*$', line):
            expected.append((element, match.group(1), match.group(2) if match.group(2) is not None else match.group(3)))
    assert len(expected) > 40
    assert sorted(expected) == sorted(ours)


@pytest.mark.parametrize("short, exported, exposure", [
    ("MainActivity", True, "exposed"),
    ("ExplicitFalseActivity", False, "not_exported"),
    ("ResourceFalseActivity", False, "not_exported"),
    ("DeepLinkActivity", True, "exposed"),
    ("NoFilterActivity", False, "not_exported"),
    ("SignatureActivity", True, "protected"),
    ("DisabledActivity", True, "disabled"),
    ("OpenAlias", True, "exposed"),
    ("OpenService", True, "exposed"),
    ("WeakService", True, "exposed"),
    ("StrongService", True, "protected"),
    ("BootReceiver", True, "exposed"),
    ("HalfOpenProvider", True, "exposed"),
    ("ImplicitProvider", False, "not_exported"),
])
def test_effective_export_state(short, exported, exposure):
    entry = component("insecure", short)
    assert (entry["exported"], entry["exposure"]) == (exported, exposure)


def test_not_exported_components_are_never_reported():
    reported = {f["component"] for f in report("insecure")["findings"] if f["category"] == "exposure"}
    for short in ("ExplicitFalseActivity", "ResourceFalseActivity", "NoFilterActivity", "ImplicitProvider"):
        assert f"com.example.insecure.{short}" not in reported


def test_provider_read_and_write_guards_are_separate():
    entry = component("insecure", "HalfOpenProvider")
    assert entry["read_guard"]["strength"] == "strong"
    assert entry["write_guard"]["strength"] == "none"
    assert entry["grant_uri_permissions"] is True
    assert entry["protection"]["weakest_access"] == "write"
    [finding] = [f for f in report("insecure")["findings"] if f["component"] == entry["name"]]
    assert finding["severity"] == "high"


def test_severity_follows_context():
    by_component = {f["component"].rsplit(".", 1)[-1]: f
                    for f in report("insecure")["findings"] if f["category"] == "exposure" and f["component"]}
    severities = {name: item["severity"] for name, item in by_component.items()}
    assert severities["MainActivity"] == "info"
    assert severities["WeakService"] == "low"
    assert severities["OpenService"] == "medium"
    assert severities["StrongService"] == "info"
    assert severities["OpenAlias"] == "medium"
    assert "does not" in by_component["OpenAlias"]["description"]
    assert by_component["StrongService"]["validation_status"] == "protected"
    assert len(set(severities.values())) > 2


def test_alias_does_not_inherit_the_target_permission():
    assert component("insecure", "OpenAlias")["guard"]["permission"] is None


def test_application_permission_inheritance_and_clearing():
    assert component("secure", "InheritedService")["guard"]["source"] == "application"
    assert component("secure", "SharedProvider")["exposure"] == "protected"
    assert component("secure", "MainActivity")["guard"]["permission"] is None


def test_provider_default_depends_on_target_sdk():
    assert component("legacy", "DefaultProvider")["exported"] is True
    assert component("legacy", "DefaultProvider")["declared_exported"] is None
    assert component("legacy", "ClosedProvider")["exported"] is False


def test_android_12_explicit_export_rule_is_target_dependent():
    assert not findings("insecure", "android_missing_explicit_exported")  # targetSdk 30
    rule = next(r for r in report("insecure")["rules"] if r["check"] == "component.explicit_exported")
    assert rule["status"] == "skipped"


def test_secure_app_has_no_actionable_findings():
    assert {f["severity"] for f in report("secure")["findings"]} == {"info"}
    assert report("secure")["risk"]["score"] == 100


def test_resource_references_resolve_through_chains():
    application = report("insecure")["manifest"]["application"]
    assert application["uses_cleartext_traffic"]["value"] is True
    assert report("insecure")["manifest"]["unresolved"] == []


def test_network_security_config_values():
    network = report("insecure")["network_security"]
    assert network["base_cleartext_permitted"] is True
    assert [d["domains"] for d in network["cleartext_domains"]] == [["legacy.example.com"]]
    assert findings("insecure", "android_nsc_trusts_user_certificates")


def test_modern_permissions_are_classified_from_the_database():
    entries = {p["name"].rsplit(".", 1)[-1]: p for p in report("insecure")["permissions"]}
    assert entries["POST_NOTIFICATIONS"]["protection_level"] == "dangerous"
    assert entries["POST_NOTIFICATIONS"]["added_in"] == "33"
    assert entries["INTERNET"]["grant"] == "granted_at_install"
    assert entries["SYSTEM_ALERT_WINDOW"]["special_access"] is True
    assert entries["WRITE_EXTERNAL_STORAGE"]["effective_at_target_sdk"] is False
    assert entries["PERMISSION"]["protection_level"] == "unknown"
    assert report("insecure")["permission_summary"]["declared"] == 6


def test_signing_metadata():
    signing = report("insecure")["signing"]
    assert signing["schemes"] == ["v1", "v2", "v3"]
    assert signing["signature_verification"] == "not_performed"
    assert findings("insecure", "android_debug_signing_certificate")
    assert not findings("secure", "android_debug_signing_certificate")
    assert len({c["sha256"] for c in report("secure")["signing"]["certificates"]}) == 1


def test_stage_telemetry_never_reports_skipped_work_as_passed():
    stages = {s["name"]: s["status"] for s in report("insecure")["stages"]}
    assert stages["dex"] == "skipped"
    assert stages["dynamic"] == "skipped"
    rules = {r["check"]: r["status"] for r in report("insecure")["rules"]}
    assert rules["webview.javascript_bridge"] == "skipped"
    assert "native" not in report("insecure")["risk"]["incomplete_stages"]


@pytest.mark.parametrize("name", ["insecure", "secure", "legacy"])
def test_mobile_and_binary_modules_report_identical_facts(name):
    mobile = asyncio.run(MobileEngine().scan_apk(data(name), f"{name}.apk"))
    apk = asyncio.run(APKParser().parse(data(name)))
    binary_info = {"format": "apk", "indicators": apk.indicators, "metadata": apk.metadata,
                   "secrets": apk.secrets, "capabilities": apk.capabilities}
    binary = VulnerabilityScanner().scan_artifact_metadata(binary_info)
    expected = {(f["rule_id"], f["fingerprint"], f["severity"]) for f in report(name)["findings"]}
    assert {(f["rule_id"], f["fingerprint"], f["severity"])
            for f in mobile["findings"] if f["fingerprint"]} == expected
    assert {(v.type, v.evidence["fingerprint"], v.severity)
            for v in binary if v.evidence.get("source") == "android_intel"} == expected
    # No second, string-based manifest finding sits next to the canonical one.
    assert not [v for v in binary if v.type in ("android_exposed_components", "android_debuggable_build")]
    assert mobile["package_identifier"] == apk.package_name
    assert mobile["metadata"]["exported_components"] == apk.metadata["exported_components"]
    assert mobile["duration_ms"] > 0
    assert mobile["artifact"]["sha256"] == report(name)["artifact"]["sha256"]
