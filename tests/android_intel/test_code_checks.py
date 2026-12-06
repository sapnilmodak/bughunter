"""TLS validator, data-flow and root-detection checks, with their false-positive cases."""

import asyncio

import pytest

from siorf.android_intel import analyze_apk
from siorf.binary_analysis.parsers.apk_parser import APKParser
from siorf.binary_analysis.static_analyzer.vulnerability_scanner import VulnerabilityScanner
from siorf.mobile import MobileEngine
from tests.android_intel.builders import apk, dex, manifest

OBJ = "Ljava/lang/Object;"
TM = ["Ljavax/net/ssl/X509TrustManager;"]
HV = ["Ljavax/net/ssl/HostnameVerifier;"]
INTENT = "Landroid/content/Intent;"
WEB = "Landroid/webkit/WebView;"
RULES = ("android_trust_validator_bypass", "android_source_to_sink_flow", "android_root_detection_logic")


def package(classes):
    return apk(manifest(), {"classes.dex": dex(classes)})


def found(classes):
    report = analyze_apk(package(classes))
    assert report["stages"] and not report["dex"]["errors"], report["dex"]
    return [f["rule_id"] for f in report["findings"] if f["rule_id"] in RULES]


def one(method, body, interfaces=(), name="Lcom/x/a;", parent=OBJ):
    return {name: (parent, {method: body}, list(interfaces))}


@pytest.mark.parametrize("classes", [
    one("verify", [("const4", 0, 1), ("return-value", 0)], HV),
    one("checkServerTrusted", [("return",)], TM),
    one("checkServerTrusted", [("return",)], parent="Ljavax/net/ssl/X509ExtendedTrustManager;"),
    # Implemented through the app's own base class.
    {"Lcom/x/Base;": (OBJ, {}, HV), "Lcom/x/b;": ("Lcom/x/Base;", {"verify": [("const16", 2, 1), ("return-value", 2)]})},
])
def test_accept_all_validators_are_found_whatever_they_are_named(classes):
    assert found(classes) == ["android_trust_validator_bypass"]


@pytest.mark.parametrize("classes", [
    one("verify", [("const4", 0, 0), ("return-value", 0)], HV),                      # rejects everything
    one("verify", [("const4", 0, 1), ("return-value", 3)], HV),                      # returns something else
    one("verify", [("const4", 0, 1), ("return-value", 0)], name="Lcom/x/HostnameVerifier;"),  # not that interface
    one("checkClientTrusted", [("return",)], TM),                                    # normal in a client app
    one("checkServerTrusted", [("return",)]),                                        # unrelated class
    one("checkServerTrusted", [("throw", 0)], TM),                                   # rejects everything
    one("checkServerTrusted", [("invoke", "Lcom/x/Pins;", "check", [0]), ("return",)], TM),
    one("checkServerTrusted", [("if-eqz", 0, 3), ("throw", 0), ("return",)], TM),
])
def test_validators_that_may_reject_are_not_reported(classes):
    assert found(classes) == []


def flow(*middle, source=(INTENT, "getStringExtra"), sink=(WEB, "loadUrl", [3, 2])):
    body = [("invoke", source[0], source[1], [0, 1]), ("move-result", 2), *middle,
            ("invoke", *sink), ("return",)]
    return one("a", body)


@pytest.mark.parametrize("classes", [
    flow(),
    flow(("const16", 5, 7)),                                    # unrelated 2-unit instruction in between
    flow(("move", 4, 2), sink=(WEB, "loadUrl", [3, 4])),
    flow(source=("Landroid/net/Uri;", "getQueryParameter"), sink=("Ljava/lang/Runtime;", "exec", [3, 2])),
])
def test_external_input_reaching_a_sink_is_found(classes):
    assert found(classes) == ["android_source_to_sink_flow"]


@pytest.mark.parametrize("classes", [
    flow(("const-string", 2, "https://safe.example")),                            # overwritten
    flow(("const16", 2, 5)),
    flow(("const4", 2, 0)),
    flow(("move", 2, 6)),
    flow(("invoke", "Lcom/x/S;", "clean", [2]), ("move-result", 2)),              # replaced by a call result
    flow(("if-eqz", 1, 2)) if False else flow(("goto", 1)),                       # control flow in between
    flow(source=("Ljava/util/ResourceBundle;", "getString")),                     # not external input
    flow(source=("Landroid/app/PendingIntent;", "getStringExtra")),
    flow(sink=("Lcom/x/Loader;", "loadUrl", [3, 2])),                             # not a WebView
    flow(sink=(WEB, "loadUrl", [2, 5])),                                          # tainted value is the receiver
    one("a", [("invoke", INTENT, "getStringExtra", [0, 1]), ("invoke", "Lcom/x/S;", "tick", [4]),
              ("move-result", 2), ("invoke", WEB, "loadUrl", [3, 2]), ("return",)]),
])
def test_values_that_are_not_external_are_not_reported(classes):
    assert found(classes) == []


def test_root_detection_needs_the_string_to_be_used_before_a_branch():
    used = one("r", [("const-string", 0, "/system/xbin/su"), ("invoke", "Ljava/io/File;", "<init>", [1, 0]),
                     ("if-eqz", 1, 2), ("return",), ("return",)])
    unused = one("r", [("const-string", 0, "/system/xbin/su"), ("if-eqz", 1, 2), ("return",), ("return",)])
    assert found(used) == ["android_root_detection_logic"]
    assert found(unused) == []


def test_both_modules_report_the_same_code_findings():
    data = package({**one("verify", [("const4", 0, 1), ("return-value", 0)], HV),
                    **{"Lcom/x/f;": flow()["Lcom/x/a;"]}})
    mobile = asyncio.run(MobileEngine().scan_apk(data, "x.apk"))
    parsed = asyncio.run(APKParser().parse(data))
    binary = VulnerabilityScanner().scan_artifact_metadata(
        {"format": "apk", "indicators": parsed.indicators, "metadata": parsed.metadata})
    from_mobile = {f["fingerprint"] for f in mobile["findings"] if f["rule_id"] in RULES}
    from_binary = [v for v in binary if v.type in RULES]
    assert len(from_mobile) == 2
    assert {v.evidence["fingerprint"] for v in from_binary} == from_mobile
    assert len(from_binary) == 2  # no second copy from an older implementation


def test_checks_are_skipped_without_code():
    report = analyze_apk(apk(manifest()))
    statuses = {r["check"]: r["status"] for r in report["rules"]}
    assert statuses["tls.trust_validation"] == statuses["dataflow.external_input"] == "skipped"
