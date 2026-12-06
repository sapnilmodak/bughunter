from types import SimpleNamespace

import pytest

from siorf.exploitation.manual_verify import _GUIDES, _classify, build_manual_verification


@pytest.fixture(scope="module")
def ScanService():
    # siorf.api pulls in fastapi/orjson; skip (don't fail) where that can't load,
    # e.g. a host whose application-control policy blocks the orjson DLL.
    try:
        from siorf.api.services.scan_service import ScanService as cls
    except ImportError as exc:
        pytest.skip(f"scan_service not importable here: {exc}")
    return cls

# One representative real vulnerability name per guide class.
SAMPLES = {
    "sqli": "sqli", "nosqli": "nosqli", "xss": "xss", "csp": "csp_bypass", "ssti": "ssti",
    "csrf": "csrf", "clickjacking": "clickjacking", "spoofing": "content_spoofing",
    "headers": "missing_hsts", "tls": "insecure_transport", "jwt": "jwt_none_algorithm_bypass",
    "oauth": "oauth_missing_state_parameter", "saml": "saml_xml_signature_wrapping",
    "graphql": "graphql_introspection_enabled", "websocket": "websocket_missing_origin_validation",
    "authz": "multi_role_authorization_diff", "ssrf": "ssrf", "traversal": "path_traversal",
    "redirect": "open_redirect", "component": "outdated_component",
    "logic": "business_logic_price_manipulation", "ratelimit": "api_rate_limit_missing",
    "exposure": "sensitive_file_exposure", "misconfig": "security_misconfiguration",
    "generic": "something_unknown",
}


def _finding(vuln, **kw):
    base = {"vulnerability": vuln, "endpoint": "http://t.local/app/item", "method": "GET",
            "parameter": "id", "payload": "1' OR '1'='1"}
    base.update(kw)
    return base


def test_samples_cover_every_guide():
    assert set(SAMPLES) == set(_GUIDES)


@pytest.mark.parametrize("cls,vuln", SAMPLES.items())
def test_every_class_builds_a_complete_guide(cls, vuln):
    assert _classify(_finding(vuln)) == cls
    g = build_manual_verification(_finding(vuln))
    for key in ("summary", "confirm", "expected", "manual_steps", "false_positive_check", "impact", "fix"):
        assert g[key], f"{cls}: empty {key}"
    text = " ".join(g["manual_steps"] + g["false_positive_check"] + [g["summary"], g["expected"]])
    assert "{" not in text.replace("{{", "").replace('{"', "").replace("{__", "").replace("{7", "").replace("${7", "") or cls in ("graphql", "nosqli", "ssti")
    assert g["destructive"] is False


def test_format_braces_render_literally():
    ssti = " ".join(build_manual_verification(_finding("ssti"))["manual_steps"])
    assert "{{7*7}}" in ssti and "${7*7}" in ssti
    gql = " ".join(build_manual_verification(_finding("graphql_introspection_enabled"))["manual_steps"])
    assert '{"query":"{__schema{types{name}}}"}' in gql
    nosql = " ".join(build_manual_verification(_finding("nosqli"))["manual_steps"])
    assert '{"id": {"$ne": null}}' in nosql


def test_sqli_gives_baseline_and_attack_curl():
    g = build_manual_verification(_finding("sqli"))
    cmds = [c for c in g["confirm"] if c.startswith("curl")]
    assert any("id=1'" not in c and "id=1" in c for c in cmds)           # baseline
    assert any("OR" in c for c in cmds)                                   # attack payload
    assert any("1%27%27" in c for c in cmds)                              # quote-repair control


def test_time_based_payload_adds_timing_commands():
    g = build_manual_verification(_finding("sqli", payload="1; SELECT pg_sleep(5)--"))
    assert sum("time_total" in c for c in g["confirm"]) == 2


def test_response_is_never_invented():
    none = build_manual_verification(_finding("xss"))
    assert none["response"] is None and none["response_source"] is None
    got = build_manual_verification(_finding("xss", test_results={"status_code": 200, "response_text": "<b>hit</b>"}))
    assert "<b>hit</b>" in got["response"] and got["response_source"] == "scanner_capture"
    assert got["request_source"] == "reconstructed_from_finding"


def test_post_finding_uses_body_not_query():
    g = build_manual_verification(_finding("sqli", method="POST"))
    assert any("--data-raw" in c and "-X POST" in c for c in g["confirm"])


def test_null_fields_do_not_render_none():
    g = build_manual_verification({"vulnerability": "security_misconfiguration", "endpoint": "http://t.local/",
                                   "method": None, "parameter": None, "payload": None})
    assert "None" not in " ".join(g["confirm"] + g["manual_steps"])


JOB = SimpleNamespace(poc_results=None)


def test_attach_poc_default_is_unchanged_for_lists(ScanService):
    out = ScanService._attach_poc(_finding("xss"), JOB)
    assert "poc" not in out


def test_full_attach_builds_poc_marks_template_and_never_verifies(ScanService):
    out = ScanService._attach_poc(_finding("xss", payload="<script>1</script>"), JOB, full=True)
    poc = out["poc"]
    assert poc["source"] == "auto_template"
    assert poc["formats"]["curl"].startswith("curl")
    assert poc["confirm"] and poc["manual_steps"] and poc["expected"] and poc["false_positive_check"]
    assert not out.get("poc_verified")


def test_full_attach_keeps_existing_poc_fields_and_verified_flag(ScanService):
    existing = {"title": "mine", "confirm": ["nuclei -u x"], "expected": "custom"}
    f = _finding("xss", poc=existing, poc_verified=True)
    out = ScanService._attach_poc(f, JOB, full=True)
    assert out["poc"]["confirm"] == ["nuclei -u x"] and out["poc"]["expected"] == "custom"
    assert out["poc"]["manual_steps"]                   # blank filled
    assert "source" not in out["poc"]                   # not a template
    assert out["poc_verified"] is True                  # untouched
