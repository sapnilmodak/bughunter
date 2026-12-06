"""Edge cases built byte-by-byte: encodings, WebView evidence, failures, limits."""

import asyncio
import io
import zipfile

import pytest

from siorf.android_intel import analyze_apk, risk
from siorf.android_intel.axml import AXMLError, parse_axml
from siorf.android_intel.manifest import build_manifest
from siorf.android_intel.permissions import lookup
from siorf.binary_analysis.parsers.apk_parser import APKParser
from siorf.binary_analysis.static_analyzer.vulnerability_scanner import VulnerabilityScanner
from siorf.mobile import MobileEngine
from siorf.mobile.engine import MobileParseError
from tests.android_intel.builders import El, Ref, apk, axml, dex, intent, manifest

WEBVIEW = "Landroid/webkit/WebView;"
SETTINGS = "Landroid/webkit/WebSettings;"


def model(**kwargs):
    return build_manifest(parse_axml(manifest(**kwargs)))


def activity(name=".A", **attrs):
    return El("activity", {"name": name, **attrs})


@pytest.mark.parametrize("utf8", [True, False])
@pytest.mark.parametrize("blank", [True, False])
def test_encodings_and_obfuscated_attribute_names(utf8, blank):
    root = El("manifest", plain={"package": "com.x"}, children=[El("application", {"debuggable": True}, [
        El("activity", {"name": ".A", "exported": False}, [intent("a.b")])])])
    result = build_manifest(parse_axml(axml(root, utf8=utf8, blank_attribute_names=blank)))
    assert result.application["debuggable"].value is True
    assert result.components[0].exported is False


def test_more_than_256_strings():
    result = model(components=[activity(f".A{i}", exported=True) for i in range(400)])
    assert len(result.components) == 400
    assert result.components[-1].name == "com.test.app.A399"


@pytest.mark.parametrize("target, expected", [(16, True), (17, False)])
def test_provider_default_boundary(target, expected):
    result = model(target=target, components=[El("provider", {"name": ".P", "authorities": "a"})])
    assert result.components[0].exported is expected


def test_android_12_missing_export_is_flagged():
    report = analyze_apk(apk(manifest(target=31, components=[
        El("activity", {"name": ".A"}, [intent("x.y")])])))
    assert [f for f in report["findings"] if f["rule_id"] == "android_missing_explicit_exported"]


def test_unresolvable_exported_is_undetermined_not_false():
    report = analyze_apk(apk(manifest(components=[activity(exported=Ref(0x7F010000))])))
    component = report["components"][0]
    assert component["exported"] is None and component["exposure"] == "undetermined"
    assert report["status"] == "partial"
    assert [f["validation_status"] for f in report["findings"]
            if f["rule_id"] == "android_exported_status_undetermined"] == ["inconclusive"]


def test_undeclared_custom_permission_is_unverified():
    result = model(components=[activity(exported=True, permission="com.other.P")])
    assert result.components[0].guard.strength == "unverified"


@pytest.mark.parametrize("broken", [
    b"", b"not xml at all", b"<manifest/>", manifest()[:60], b"\x03\x00\x08\x00" + b"\xff" * 40,
])
def test_unparsable_manifest_is_a_failed_scan(broken):
    payload = apk(broken)
    report = analyze_apk(payload)
    assert report["status"] == "failed"
    assert report["findings"] == [] and report["risk"] is None and report["manifest"] is None
    stages = {s["name"]: s["status"] for s in report["stages"]}
    assert stages["manifest"] == "failed" and stages["rules"] == "skipped"
    with pytest.raises(MobileParseError) as caught:
        asyncio.run(MobileEngine().scan_apk(payload, "x.apk"))
    assert caught.value.stages


def test_binary_module_flags_an_unparsable_manifest():
    data = asyncio.run(APKParser().parse(apk(b"garbage-1.0.0")))
    assert data.package_name == "unknown" and data.version_name is None
    found = VulnerabilityScanner().scan_artifact_metadata(
        {"format": "apk", "indicators": data.indicators, "metadata": data.metadata})
    assert "android_manifest_analysis_failed" in [v.type for v in found]


def test_corrupt_bytes_raise_only_the_parser_error():
    good = manifest(components=[activity(exported=True)])
    for position in range(0, len(good), 7):
        mutated = good[:position] + b"\xff\xff\xff\xff" + good[position + 4:]
        try:
            parse_axml(mutated)
        except AXMLError:
            pass


@pytest.mark.parametrize("names, status", [
    (["base/manifest/AndroidManifest.xml"], "unsupported"), (["a.txt"], "failed"),
])
def test_unsupported_containers(names, status):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, b"x")
    report = analyze_apk(buffer.getvalue())
    assert report["status"] == "failed" and report["stages"][0]["status"] == status


def test_archive_limits_and_anomalies(monkeypatch):
    from siorf.android_intel import safezip

    traversal = apk(manifest(), {"../../etc/passwd": b"x"})
    report = analyze_apk(traversal)
    assert [f for f in report["findings"] if f["rule_id"] == "android_archive_anomaly"]
    monkeypatch.setattr(safezip, "MAX_TOTAL_UNCOMPRESSED", 100)
    assert analyze_apk(apk(manifest()))["status"] == "failed"


def webview_report(methods, extra=None):
    classes = {"Lcom/test/app/Main;": ("Landroid/app/Activity;", methods), **(extra or {})}
    return analyze_apk(apk(manifest(), {"classes.dex": dex(classes)}))


def rule_ids(report):
    return [f["rule_id"] for f in report["findings"] if f["rule_id"].startswith("android_webview")]


def test_javascript_and_bridge_are_separate_rules():
    only_js = webview_report({"a": [("const4", 1, 1), ("invoke", SETTINGS, "setJavaScriptEnabled", [0, 1]), ("return",)]})
    assert rule_ids(only_js) == ["android_webview_javascript_enabled"]
    only_bridge = webview_report({"a": [
        ("const-string", 2, "bridge"), ("invoke", WEBVIEW, "addJavascriptInterface", [0, 1, 2]), ("return",)]})
    assert rule_ids(only_bridge) == ["android_webview_js_bridge"]
    evidence = only_bridge["findings"][-1]["evidence"] if only_bridge["findings"] else []
    bridge = next(f for f in only_bridge["findings"] if f["rule_id"] == "android_webview_js_bridge")
    assert bridge["evidence"][0]["method"] == "a" and "bridge" in bridge["evidence"][0]["detail"]
    assert bridge["validation_status"] == "needs_review" and evidence is not None


def test_javascript_disabled_is_not_a_finding():
    report = webview_report({"a": [("const4", 1, 0), ("invoke", SETTINGS, "setJavaScriptEnabled", [0, 1]), ("return",)]})
    assert rule_ids(report) == []


@pytest.mark.parametrize("body", [
    [("const4", 1, 1), ("move", 1, 2), ("invoke", SETTINGS, "setJavaScriptEnabled", [0, 1]), ("return",)],
    [("const4", 1, 1), ("goto", 1), ("invoke", SETTINGS, "setJavaScriptEnabled", [0, 1]), ("return",)],
    [("invoke", SETTINGS, "setJavaScriptEnabled", [0, 1]), ("return",)],
])
def test_non_constant_argument_is_needs_review(body):
    [finding] = [f for f in webview_report({"a": body})["findings"]
                 if f["rule_id"] == "android_webview_javascript_enabled"]
    assert finding["validation_status"] == "needs_review" and finding["severity"] == "info"


def test_same_method_name_on_another_class_is_not_a_webview_call():
    report = webview_report({"a": [
        ("const-string", 2, "addJavascriptInterface"),
        ("invoke", "Lcom/test/app/Registry;", "addJavascriptInterface", [0, 1, 2]), ("return",)]})
    assert rule_ids(report) == []
    rule = next(r for r in report["rules"] if r["check"] == "webview.javascript_bridge")
    assert rule["status"] == "passed" and "no WebView invocation" in rule["reason"]


def test_call_through_a_webview_subclass_is_found():
    report = webview_report(
        {"a": [("invoke", "Lcom/test/app/Browser;", "addJavascriptInterface", [0, 1, 2]), ("return",)]},
        {"Lcom/test/app/Browser;": (WEBVIEW, {})})
    assert rule_ids(report) == ["android_webview_js_bridge"]


def test_switch_payload_is_not_decoded_as_code():
    # The payload's data words look like an invoke instruction.
    report = webview_report({"a": [
        ("return",), ("packed-payload", [0x0000306E, 0, 0]),
    ], "b": [("invoke", WEBVIEW, "addJavascriptInterface", [0, 1, 2]), ("return",)]})
    assert len([f for f in report["findings"] if f["rule_id"] == "android_webview_js_bridge"]) == 1


def test_corrupt_dex_is_reported_not_passed():
    report = analyze_apk(apk(manifest(), {"classes.dex": b"dex\n035\x00" + b"\xff" * 200}))
    stages = {s["name"]: s["status"] for s in report["stages"]}
    assert stages["dex"] == "failed" and report["status"] == "partial"
    assert {r["status"] for r in report["rules"] if r["check"].startswith("webview")} == {"skipped"}
    assert "dex" in report["risk"]["incomplete_stages"]


def test_flutter_and_native_code_are_unsupported_stages():
    report = analyze_apk(apk(manifest(), {"lib/arm64-v8a/libflutter.so": b"x", "lib/arm64-v8a/libapp.so": b"y"}))
    stages = {s["name"]: s["status"] for s in report["stages"]}
    assert stages["native"] == stages["flutter_dart"] == "unsupported"
    assert report["risk"]["provisional"] is True


def test_risk_breakdown_adds_up():
    base = {"rule_id": "r", "severity": "high", "confidence": "high", "validation_status": "static_verified"}
    result = risk.score([base, base, {**base, "rule_id": "p", "validation_status": "protected"}])
    assert result["score"] == 73 and result["total_penalty"] == 27.0
    assert sum(row["penalty"] for row in result["breakdown"]) == result["total_penalty"]


def test_permission_database():
    assert lookup("android.permission.CAMERA")["protection_level"] == "dangerous"
    assert lookup("android.permission.INTERNET")["protection_level"] == "normal"
    assert lookup("android.permission.BIND_JOB_SERVICE")["protection_level"] == "signature"
    assert lookup("android.permission.READ_MEDIA_IMAGES", 30)["defined_at_api"] is False
    assert lookup("com.example.MADE_UP") is None


def test_progress_callback_is_awaited():
    seen = []

    async def callback(stage, fraction):
        seen.append(stage)

    asyncio.run(MobileEngine().scan_apk(apk(manifest()), "x.apk", progress_callback=callback))
    assert seen == ["parsing", "analyzing", "aggregating"]
