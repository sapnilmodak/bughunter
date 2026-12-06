"""
Deep end-to-end tests for siorf.mobile.engine.MobileEngine: feeds
constructed fake IPA/APK archives through the full scan_ipa/scan_apk
pipelines and verifies the returned dict shape, finding aggregation,
risk scoring, and error handling.
"""

import zipfile

import pytest

from siorf.mobile.engine import MobileEngine

from tests.mobile.ipa_fixtures import build_ipa_bytes, build_macho_bytes


# --------------------------------------------------------------------------
# scan_ipa
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_scan_ipa_clean_bundle_produces_zero_findings_and_max_risk_score():
    ipa_bytes = build_ipa_bytes(
        bundle_id="com.acme.clean",
        version="1.0.0",
        ats={"NSAllowsArbitraryLoads": False},
    )
    engine = MobileEngine()

    result = await engine.scan_ipa(ipa_bytes, "clean.ipa")

    assert result["platform"] == "ios"
    assert result["package_identifier"] == "com.acme.clean"
    assert result["version"] == "1.0.0"
    assert result["findings"] == []
    assert result["counts_by_severity"] == {}
    assert result["counts_by_category"] == {}
    assert result["risk_score"] == 100
    assert result["risk_band"] == "clean"
    assert result["truncated"] is False
    assert "no findings" in result["summary"]


@pytest.mark.asyncio
async def test_scan_ipa_vulnerable_bundle_produces_expected_findings_and_lowers_risk_score():
    ipa_bytes = build_ipa_bytes(
        bundle_id="com.acme.risky",
        version="2.0.0",
        ats={"NSAllowsArbitraryLoads": True},
        url_schemes=["riskyapp"],
        entitlements={"get-task-allow": True},
        include_provisioning=True,
        team_identifier="RISKYTEAM1",
    )
    engine = MobileEngine()

    result = await engine.scan_ipa(ipa_bytes, "risky.ipa")

    assert result["platform"] == "ios"
    assert result["package_identifier"] == "com.acme.risky"
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "ios_ats_arbitrary_loads_allowed" in rule_ids
    assert "ios_custom_url_scheme_registered" in rule_ids
    assert "ios_get_task_allow_entitlement" in rule_ids
    assert "ios_embedded_provisioning_profile" in rule_ids

    # 1 high (ats) + 1 high (get-task-allow) + 1 info (url scheme) +
    # 1 info (provisioning) = 2*5.0 + 2*0.1 = 10.2 penalty -> score 90,
    # which is still within the "clean" band (>=90) per score_to_band -
    # the score drop is what's asserted, not the band crossing a threshold.
    assert result["risk_score"] < 100
    # Findings must be sorted with highest severity first.
    severities = [f["severity"] for f in result["findings"]]
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    ranks = [severity_rank[s] for s in severities]
    assert ranks == sorted(ranks, reverse=True)

    # counts_by_severity/category must reflect the actual findings.
    assert sum(result["counts_by_severity"].values()) == len(result["findings"])
    assert sum(result["counts_by_category"].values()) == len(result["findings"])


@pytest.mark.asyncio
async def test_scan_ipa_metadata_shape_includes_expected_ios_fields():
    ipa_bytes = build_ipa_bytes(app_name="ShapeApp", bundle_id="com.acme.shape", url_schemes=["shapescheme"])
    engine = MobileEngine()

    result = await engine.scan_ipa(ipa_bytes, "shape.ipa")

    metadata = result["metadata"]
    assert metadata["display_name"] == "TestApp"
    assert metadata["url_schemes"] == ["shapescheme"]
    assert metadata["framework_count"] == 1
    assert metadata["main_executable"] == "Payload/ShapeApp.app/ShapeApp"
    assert isinstance(metadata["url_count"], int)
    assert isinstance(metadata["urls"], list)


@pytest.mark.asyncio
async def test_scan_ipa_reports_progress_stages_in_order():
    stages = []

    def progress_callback(stage, pct):
        stages.append((stage, pct))

    engine = MobileEngine()
    await engine.scan_ipa(build_ipa_bytes(), "progress.ipa", progress_callback=progress_callback)

    assert [s for s, _ in stages] == ["parsing", "analyzing", "aggregating"]
    pct_values = [p for _, p in stages]
    assert pct_values == sorted(pct_values)


@pytest.mark.asyncio
async def test_scan_ipa_progress_callback_exceptions_are_swallowed():
    def bad_callback(stage, pct):
        raise RuntimeError("boom")

    engine = MobileEngine()
    # Must not propagate the callback's exception.
    result = await engine.scan_ipa(build_ipa_bytes(), "swallow.ipa", progress_callback=bad_callback)
    assert result["platform"] == "ios"


@pytest.mark.asyncio
async def test_scan_ipa_empty_upload_raises_value_error():
    engine = MobileEngine()
    with pytest.raises(ValueError, match="Empty upload"):
        await engine.scan_ipa(b"", "empty.ipa")


@pytest.mark.asyncio
async def test_scan_ipa_oversized_upload_raises_value_error():
    engine = MobileEngine(config={"max_upload_bytes": 100})
    ipa_bytes = build_ipa_bytes()
    assert len(ipa_bytes) > 100
    with pytest.raises(ValueError, match="exceeds max size"):
        await engine.scan_ipa(ipa_bytes, "big.ipa")


@pytest.mark.asyncio
async def test_scan_ipa_corrupt_zip_raises_value_error_wrapping_parse_error():
    engine = MobileEngine()
    with pytest.raises(ValueError, match="Failed to parse IPA"):
        await engine.scan_ipa(build_ipa_bytes(corrupt_zip=True), "corrupt.ipa")


@pytest.mark.asyncio
async def test_scan_ipa_truncates_findings_when_exceeding_max_findings():
    # Each hardcoded secret produces one finding (ios_hardcoded_secret);
    # UniversalArtifactParser._extract_secrets caps at 50 matches per scan,
    # so plant enough archive-level secret-shaped strings to exceed a small
    # max_findings configured on the engine.
    secret_blob = "\n".join(f'password: "leaked_value_{i:03d}"' for i in range(60)).encode()
    ipa_bytes = build_ipa_bytes(extra_files={"Payload/TestApp.app/dump.txt": secret_blob})

    engine = MobileEngine(config={"max_findings": 5})
    result = await engine.scan_ipa(ipa_bytes, "many_secrets.ipa")

    assert result["truncated"] is True
    assert len(result["findings"]) == 5


@pytest.mark.asyncio
async def test_scan_ipa_binary_secrets_flow_through_to_findings_with_correct_location():
    ipa_bytes = build_ipa_bytes(macho_extra_strings=[b'api_key: "sk_liv\x65_engineTest01"'])
    engine = MobileEngine()

    result = await engine.scan_ipa(ipa_bytes, "binarysecret.ipa")

    secret_findings = [f for f in result["findings"] if f["rule_id"] == "ios_hardcoded_secret"]
    assert any(f["location"] == "Mach-O binary" for f in secret_findings)


# --------------------------------------------------------------------------
# scan_apk (end-to-end using the existing production-style APK builder from
# tests/binary_analysis/test_parsers.py, which sets debuggable=true,
# allowBackup, an exported MainActivity, and the INTERNET permission.)
# --------------------------------------------------------------------------

def _build_minimal_apk_bytes() -> bytes:
    import io as _io
    from tests.binary_analysis import test_parsers as apk_parser_tests

    helper = apk_parser_tests.TestAPKParser()
    manifest = helper._build_binary_xml_manifest()

    buf = _io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
    return buf.getvalue()


@pytest.mark.asyncio
async def test_scan_apk_end_to_end_produces_expected_findings():
    apk_bytes = _build_minimal_apk_bytes()
    engine = MobileEngine()

    result = await engine.scan_apk(apk_bytes, "sample.apk")

    assert result["platform"] == "android"
    assert result["package_identifier"] == "com.example.deep"
    rule_ids = {f["rule_id"] for f in result["findings"]}
    # The manifest fixture sets debuggable/allowBackup/usesCleartextTraffic
    # true and an exported MainActivity.
    assert "android_debuggable_enabled" in rule_ids
    assert "android_allow_backup_enabled" in rule_ids
    assert "android_cleartext_traffic_allowed" in rule_ids
    assert "android_exported_component" in rule_ids
    assert result["risk_score"] < 100


@pytest.mark.asyncio
async def test_scan_apk_empty_upload_raises_value_error():
    engine = MobileEngine()
    with pytest.raises(ValueError, match="Empty upload"):
        await engine.scan_apk(b"", "empty.apk")


@pytest.mark.asyncio
async def test_scan_apk_corrupt_zip_raises_value_error_wrapping_parse_error():
    engine = MobileEngine()
    with pytest.raises(ValueError, match="Failed to parse APK"):
        await engine.scan_apk(b"not a real zip at all", "corrupt.apk")


# --------------------------------------------------------------------------
# risk score / band calculation (unit-level, exercised through the public
# scan_ipa entrypoint rather than reaching into private methods directly,
# to keep the test bound to observable behavior).
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_risk_score_never_goes_below_zero_with_many_high_severity_findings():
    # Stack multiple high-severity iOS findings (ATS + get-task-allow) plus
    # many hardcoded-secret findings (severity high) to blow past a 0 floor.
    secret_blob = "\n".join(f'token: "abcdefghijklmno{i:03d}"' for i in range(60)).encode()
    ipa_bytes = build_ipa_bytes(
        ats={"NSAllowsArbitraryLoads": True},
        entitlements={"get-task-allow": True},
        extra_files={"Payload/TestApp.app/dump.txt": secret_blob},
    )
    engine = MobileEngine()

    result = await engine.scan_ipa(ipa_bytes, "heavy.ipa")

    assert result["risk_score"] == 0
    assert result["risk_band"] == "significant concerns"
