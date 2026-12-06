"""Third-party report parsers.

All files under ``fixtures/`` are SYNTHETIC: hand-written to follow each tool's report schema,
not captured from real tool runs. Secret-looking values in them are fake.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import time
from pathlib import Path

import pytest

from siorf.finding_imports import models
from siorf.finding_imports.models import ParseError, ParseResult
from siorf.finding_imports.parsers import FORMATS, detect_format, parse

FIXTURES = Path(__file__).parent / "fixtures"
FILES = {
    "sarif": "synthetic.sarif",
    "nessus": "synthetic.nessus",
    "burp": "synthetic_burp.xml",
    "zap": "synthetic_zap.json",
    "nuclei": "synthetic_nuclei.jsonl",
    "trivy": "synthetic_trivy.json",
    "semgrep": "synthetic_semgrep.json",
    "gitleaks": "synthetic_gitleaks.json",
    "csv": "synthetic.csv",
}
SECRET = "FAKEsecretVALUE1234567890"


def load(format_id: str) -> bytes:
    return (FIXTURES / FILES[format_id]).read_bytes()


def run(format_id: str) -> ParseResult:
    return parse(load(format_id), FILES[format_id])


def dump(result: ParseResult) -> str:
    return json.dumps(dataclasses.asdict(result))


def check_contract(result: ParseResult) -> None:
    assert len(result.findings) <= models.MAX_FINDINGS
    assert len(result.warnings) <= 50
    for f in result.findings:
        assert f.title and f.target
        assert f.severity in models.SEVERITIES
        assert f.target_kind in ("url", "host", "service", "file", "package", "image")
        assert len(f.title) <= models.MAX_TITLE
        assert len(f.description) <= models.MAX_TEXT
        assert len(f.remediation) <= models.MAX_TEXT
        assert len(f.evidence) <= models.MAX_SNIPPET
        assert f.cvss_score is None or 0 <= f.cvss_score <= 10
        assert all(c.startswith("CVE-") for c in f.cves)
        assert all(c.startswith("CWE-") for c in f.cwes)
    dump(result).encode("utf-8")


# --------------------------------------------------------------------------- registry / detection

def test_formats_registry():
    assert [f.format_id for f in FORMATS] == list(FILES)


@pytest.mark.parametrize("format_id", list(FILES))
def test_detect_and_parse_every_fixture(format_id):
    data = load(format_id)
    assert detect_format(FILES[format_id], data) == format_id
    assert detect_format("", data) == format_id
    result = parse(data, format_id=format_id)
    assert result.format_id == format_id
    assert result.tool
    assert result.findings
    check_contract(result)


# --------------------------------------------------------------------------- per format mapping

def test_sarif():
    result = run("sarif")
    sql, indexed, secret = result.findings
    assert result.tool == "ExampleAnalyzer"
    assert (sql.severity, sql.target, sql.target_kind) == ("high", "app/db.py", "file")
    assert sql.cwes == ["CWE-89"]
    assert sql.cvss_score is None                      # security-severity is not copied as CVSS
    assert sql.location == "line 42, column 5"
    assert sql.evidence == "cursor.execute(q % name)"
    assert sql.remediation == "Use parameterised queries."
    assert indexed.severity == "unknown"
    assert indexed.target == "src/indexed file.py"
    assert "Value user_id is not checked." in indexed.description
    assert secret.evidence == "" and secret.severity == "high"
    assert SECRET not in dump(result)
    assert result.skipped == 2                         # no location, non-object result


def test_sarif_rejects_other_versions():
    with pytest.raises(ParseError):
        parse(b'{"version": "2.0.0", "runs": []}', format_id="sarif")


def test_nessus():
    result = run("nessus")
    tls, info, none, compliance = result.findings
    assert (tls.severity, tls.target, tls.target_kind) == ("high", "host1.example.test:443", "service")
    assert tls.rule_id == "100001"
    assert tls.cves == ["CVE-2020-0001", "CVE-2020-0002"]
    assert tls.cwes == ["CWE-327", "CWE-295"]
    assert tls.cvss_score == 7.5 and tls.cvss_vector.startswith("CVSS:3.0/")
    assert tls.location == "443/tcp (www)"
    assert "SESSIONVALUE123" not in dump(result) and "Server: example" in tls.evidence
    assert (info.severity, info.target_kind, info.remediation) == ("info", "host", "")
    assert none.severity == "unknown" and none.cvss_score is None and none.cves == []
    assert compliance.title == "1.1 Password policy"
    assert compliance.remediation == "Set a policy."
    assert any("passed compliance" in w for w in result.warnings)


def test_burp():
    result = run("burp")
    xss, info = result.findings
    assert xss.severity == "high"
    assert xss.target == "https://app.example.test/search" and xss.target_kind == "url"
    assert xss.rule_id == "2097920" and xss.cwes == ["CWE-79"]
    assert xss.location == "/search [q parameter]"
    assert "XSS background & context." in xss.description and "<b>" not in xss.description
    assert "GET /search?q=x HTTP/1.1" in xss.evidence and "HTTP/1.1 200 OK" in xss.evidence
    everything = dump(result)
    for value in ("TOKENVALUE123", "COOKIEVALUE456", "NEWCOOKIE789"):
        assert value not in everything
    assert info.severity == "info" and info.evidence == ""
    assert any("base64" in w for w in result.warnings)
    assert any("false positive" in w for w in result.warnings)


def test_burp_large_base64_message_is_bounded_and_redacted():
    request = b"GET / HTTP/1.1\r\nCookie: a=COOKIEVALUE456" + b"x" * 200000 + b"\r\n\r\n"
    xml = (b"<issues><issue><name>n</name><host>https://h.example.test</host><path>/</path>"
           b"<severity>Low</severity><requestresponse><request base64='true'>"
           + base64.encodebytes(request) + b"</request></requestresponse></issue></issues>")
    result = parse(xml, format_id="burp")
    assert "COOKIEVALUE456" not in dump(result)
    check_contract(result)


def test_zap():
    result = run("zap")
    first, second, norisk = result.findings
    assert first.severity == "high" and first.cwes == ["CWE-79"] and first.cves == ["CVE-2021-1111"]
    assert first.target == "https://zap.example.test/a?q=1"
    assert first.location == "GET parameter q"
    assert first.description == "Reflected input."
    assert "<script>" in first.evidence
    assert second.location == "POST parameter name"
    assert norisk.severity == "unknown" and norisk.cwes == []
    assert norisk.target == "https://zap.example.test"
    everything = dump(result)
    for value in ("COOKIEVALUE456", "NEWCOOKIE789", "QkFTSUNWQUxVRQ"):
        assert value not in everything


def test_nuclei_jsonl():
    result = run("nuclei")
    rce, token, port = result.findings
    assert rce.severity == "critical" and rce.cvss_score == 10.0
    assert rce.cves == ["CVE-2021-44228"] and rce.cwes == ["CWE-502"]
    assert rce.target_kind == "url" and rce.location == "matcher dns"
    assert "TOKENVALUE123" not in dump(result) and "COOKIEVALUE456" not in dump(result)
    assert token.severity == "unknown" and token.evidence == ""
    assert SECRET not in dump(result)
    assert (port.target_kind, port.severity, port.cves, port.cwes) == ("service", "info", [], [])
    assert result.skipped == 1


def test_nuclei_json_array():
    lines = [line for line in load("nuclei").decode().splitlines() if line.startswith("{")]
    data = ("[" + ",".join(lines) + "]").encode()
    assert detect_format("out.json", data) == "nuclei"
    assert len(parse(data).findings) == 3


def test_nuclei_jsonl_with_broken_first_line_is_detected():
    data = b"{broken\n" + load("nuclei")
    assert detect_format("x.jsonl", data) == "nuclei"
    assert parse(data).skipped == 2


def test_trivy():
    result = run("trivy")
    vuln, bare, config, secret = result.findings
    assert (vuln.severity, vuln.target, vuln.target_kind) == ("critical", "libexample@1.0.0", "package")
    assert vuln.cvss_score == 9.8 and vuln.cvss_vector == "CVSS:3.1/NVD"
    assert vuln.cves == ["CVE-2023-0001"] and vuln.cwes == ["CWE-787"]
    assert vuln.remediation == "Upgrade libexample to version 1.0.1."
    assert vuln.location == "example/image:1.0 (debian 12)"
    assert (bare.severity, bare.cves, bare.cvss_score, bare.remediation) == ("unknown", [], None, "")
    assert (config.target, config.location) == ("Dockerfile", "lines 1-2")
    assert config.evidence == "1: FROM debian"
    assert (secret.target, secret.location, secret.evidence) == ("app/settings.py", "line 7", "")
    assert SECRET not in dump(result)


def test_trivy_legacy_array_and_empty_report():
    legacy = json.dumps(json.loads(load("trivy"))["Results"]).encode()
    assert detect_format("t.json", legacy) == "trivy"
    assert len(parse(legacy).findings) == 4
    empty = b'{"SchemaVersion": 2, "ArtifactName": "x"}'
    assert parse(empty).findings == []


def test_semgrep():
    result = run("semgrep")
    ev, secret, none = result.findings
    assert (ev.severity, ev.target, ev.cwes) == ("high", "app.py", ["CWE-95"])
    assert ev.location == "line 10, column 3 (ends line 11)"
    assert ev.evidence == "eval(user_input)"
    assert secret.severity == "medium" and secret.evidence == "" and secret.remediation == ""
    assert SECRET not in dump(result)
    assert none.severity == "unknown" and none.evidence == ""
    assert result.skipped == 1
    assert any("scan errors" in w for w in result.warnings)


def test_gitleaks_never_stores_secrets():
    result = run("gitleaks")
    (leak,) = result.findings
    assert leak.severity == "unknown" and leak.cwes == [] and leak.evidence == ""
    assert leak.target == "src/settings.py"
    assert leak.location == "line 12, column 4, commit 0123456789abcdef0123456789abcdef01234567"
    everything = dump(result)
    assert SECRET not in everything and "person@example.test" not in everything
    assert result.skipped == 1


def test_gitleaks_secret_repeated_in_other_fields_is_scrubbed():
    entry = {"RuleID": "r", "File": f"dir/{SECRET}.txt", "Secret": SECRET,
             "Description": "x" * 290 + SECRET}
    result = parse(json.dumps([entry]).encode(), format_id="gitleaks")
    assert "FAKEsecret" not in dump(result)


def test_csv():
    result = run("csv")
    sql, service, odd = result.findings
    assert sql.severity == "high" and sql.cvss_score == 8.1
    assert sql.cves == ["CVE-2022-1234", "CVE-2022-5678"]
    assert sql.cwes == ["CWE-89", "CWE-79"]
    assert sql.description == "Multi-line\ndescription"
    assert (service.severity, service.target_kind) == ("unknown", "service")
    assert service.cvss_score is None and service.cvss_vector == "CVSS:3.1/AV:N/AC:L"
    assert (odd.severity, odd.target_kind, odd.cvss_score) == ("unknown", "file", None)
    assert result.skipped == 2


def test_csv_semicolon_bom_and_target_kinds():
    data = ("﻿title;severity;target\n"
            "a;low;10.0.0.1\nb;low;app.py:12\nc;low;host.example.test\n").encode()
    assert detect_format("r.csv", data) == "csv"
    assert [f.target_kind for f in parse(data).findings] == ["host", "file", "host"]


def test_url_credentials_are_removed_from_targets():
    data = b"title,severity,target\nt,low,https://user:pw@h.example.test/x\n"
    assert parse(data).findings[0].target == "https://h.example.test/x"


# --------------------------------------------------------------------------- header redaction

@pytest.mark.parametrize("line", [
    "Authorization: Bearer LEAKVALUE",
    "proxy-authorization: Basic LEAKVALUE",
    "Cookie: a=LEAKVALUE",
    "Set-Cookie: a=LEAKVALUE; Path=/",
    "Authorization:\r\n  LEAKVALUE",
    '{"Authorization": "Bearer LEAKVALUE"}',
    '{\\"Cookie\\": \\"LEAKVALUE\\"}',
    "curl -H 'Cookie: a=LEAKVALUE' https://h.example.test",
])
def test_evidence_headers_are_redacted(line):
    entry = {"template-id": "t", "matched-at": "https://h.example.test", "request": line}
    result = parse(json.dumps(entry).encode(), format_id="nuclei")
    assert "REDACTED" in result.findings[0].evidence
    assert "LEAKVALUE" not in dump(result)


# --------------------------------------------------------------------------- hostile XML

ENTITY_DOCUMENTS = [
    b'<!DOCTYPE issues [<!ENTITY a "aaaa">]><issues/>',
    b'<!DOCTYPE issues [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><issues><issue><name>&b;</name></issue></issues>',
    b'<!DOCTYPE issues [<!ENTITY x SYSTEM "file:///etc/passwd">]><issues><issue><name>&x;</name></issue></issues>',
    b'<!DOCTYPE issues [<!ENTITY % p SYSTEM "http://192.0.2.1/e.dtd"> %p;]><issues/>',
    b'<!DOCTYPE issues SYSTEM "http://192.0.2.1/e.dtd"><issues/>',
    b'<!DOCTYPE issues PUBLIC "-//x//y" "http://192.0.2.1/e.dtd"><issues/>',
    b'<!DOCTYPE issues [<!NOTATION n SYSTEM "n"><!ENTITY u SYSTEM "u" NDATA n>]><issues/>',
]


@pytest.mark.parametrize("document", ENTITY_DOCUMENTS,
                         ids=[f"dtd{i}" for i in range(len(ENTITY_DOCUMENTS))])
@pytest.mark.parametrize("format_id", ["auto", "burp"])
def test_entities_and_external_dtds_are_rejected(document, format_id):
    with pytest.raises(ParseError):
        parse(document, format_id=format_id)


def test_utf16_entity_declaration_is_rejected():
    document = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE issues [<!ENTITY a "a">]><issues/>'
    with pytest.raises(ParseError):
        parse(document.encode("utf-16"))


def test_parameter_entity_reference_without_declaration_expands_nothing():
    document = (b'<!DOCTYPE issues [%undeclared;]><issues><issue><name>n&amp;m</name>'
                b'<host>h</host></issue></issues>')
    assert parse(document, format_id="burp").findings[0].title == "n&m"


def test_attlist_defaults_are_not_applied():
    document = (b'<!DOCTYPE issues [<!ATTLIST request base64 CDATA "true">]><issues><issue><name>n</name>'
                b'<host>h</host><requestresponse><request>GET / HTTP/1.1</request></requestresponse>'
                b'</issue></issues>')
    assert "GET / HTTP/1.1" in parse(document, format_id="burp").findings[0].evidence


BAD_XML = [
    b"<issues>",
    b"<issues></wrong>",
    b"<other/>",
    b"<?xml version='1.0' encoding='no-such-encoding'?><issues/>",
    b"<?xml version='1.0' encoding='shift_jis'?><issues/>",
    b"<issues><issue><name>\xff\xfe\xfd</name></issue></issues>",
    b"<issues>" + b"<a>" * 100000 + b"</a>" * 100000 + b"</issues>",
]


# Explicit ids: a huge parameter in the test name breaks pytest on Windows.
@pytest.mark.parametrize("document", BAD_XML, ids=[f"xml{i}" for i in range(len(BAD_XML))])
def test_bad_xml(document):
    with pytest.raises(ParseError):
        parse(document, format_id="burp")


def test_oversized_record_is_skipped():
    document = (b"<issues><issue>" + b"<a/>" * 30000 + b"</issue>"
                b"<issue><name>ok</name><host>h</host></issue></issues>")
    result = parse(document, format_id="burp")
    assert [f.title for f in result.findings] == ["ok"] and result.skipped == 1


def test_wrong_xml_format_selected():
    with pytest.raises(ParseError):
        parse(load("burp"), format_id="nessus")


# --------------------------------------------------------------------------- hostile JSON / CSV

JSON_FORMATS = ["sarif", "zap", "nuclei", "trivy", "semgrep", "gitleaks"]

HOSTILE = [
    b"[" * 200000 + b"]" * 200000,
    b'{"a":' * 200000 + b"1" + b"}" * 200000,
    b"\xff\xfe\x00",
    b"\x80\x81\x82",
    b"{",
    b"null",
    b"42",
    b'"text"',
    b"[1, 2, 3]",
    b"[null]",
    b'{"runs": 5}',
    b'{"version": "2.1.0", "runs": [1, {"results": 3}, {"tool": 4, "results": [{"locations": 5}]}]}',
    b'{"site": [1, {"alerts": [2, {"instances": [3]}]}]}',
    b'{"Results": [1, {"Vulnerabilities": 2, "Secrets": [3, {"Code": 4}]}]}',
    b'{"results": [1, {"check_id": [], "extra": 5, "start": "x"}]}',
    b'[{"RuleID": [], "File": {}}]',
    b'[{"template-id": {}, "info": [], "matched-at": 1}]',
    b'{"big": ' + b"9" * 10000 + b"}",
    b"title,severity,target\n\"" + b"a" * 300000 + b"\",low,h\n",
    b"title,severity,target\na\x00,low,h\n",
]


@pytest.mark.parametrize("data", HOSTILE, ids=[f"hostile{i}" for i in range(len(HOSTILE))])
@pytest.mark.parametrize("format_id", ["auto", "burp", "nessus", "csv", *JSON_FORMATS])
def test_hostile_input_only_raises_parse_error(data, format_id):
    try:
        result = parse(data, "upload", format_id)
    except ParseError:
        return
    check_contract(result)


@pytest.mark.parametrize("format_id", list(FILES))
def test_mutated_fixtures_only_raise_parse_error(format_id):
    data = load(format_id)
    step = max(1, len(data) // 150)
    for offset in range(0, len(data), step):
        for mutated in (data[:offset], data[:offset] + b"\x00\xff<{[\"" + data[offset + 3:]):
            try:
                result = parse(mutated, FILES[format_id], format_id)
            except ParseError:
                continue
            check_contract(result)


def _replace_everywhere(value, replacement):
    """Yield copies of a JSON document with one node at a time swapped for a wrong type."""
    yield replacement
    if isinstance(value, dict):
        for key, child in value.items():
            for changed in _replace_everywhere(child, replacement):
                yield {**value, key: changed}
    elif isinstance(value, list):
        for index, child in enumerate(value):
            for changed in _replace_everywhere(child, replacement):
                yield value[:index] + [changed] + value[index + 1:]


@pytest.mark.parametrize("format_id", ["sarif", "zap", "trivy", "semgrep", "gitleaks"])
@pytest.mark.parametrize("replacement", [None, True, -1, 10**30, 1e308, "", "\ud800\x01x", [], {}, [{}]])
def test_wrong_types_anywhere(format_id, replacement):
    document = json.loads(load(format_id))
    for changed in _replace_everywhere(document, replacement):
        try:
            result = parse(json.dumps(changed).encode(), format_id=format_id)
        except ParseError:
            continue
        check_contract(result)


@pytest.mark.parametrize("replacement", [None, True, -1, 10**400, "", "\ud800\x01x", [], {}, [{}]])
def test_wrong_types_anywhere_nuclei(replacement):
    record = json.loads(load("nuclei").decode().splitlines()[0])
    for changed in _replace_everywhere(record, replacement):
        try:
            result = parse(json.dumps([changed]).encode(), format_id="nuclei")
        except ParseError:
            continue
        check_contract(result)


@pytest.mark.parametrize("data", [b"", b"   \n", b"hello world", b"<html/>", b"[]", b"{}",
                                  b'<OWASPZAPReport/>', b"a,b,c\n1,2,3\n"])
def test_unknown_or_ambiguous(data):
    with pytest.raises(ParseError):
        detect_format("report", data)


def test_ambiguous_document_is_reported():
    data = json.dumps([{"RuleID": "r", "File": "f"}, {"template-id": "t"}]).encode()
    with pytest.raises(ParseError, match="several formats"):
        detect_format("x.json", data)


def test_empty_list_with_explicit_format():
    assert parse(b"[]", format_id="gitleaks").findings == []
    assert parse(b"[]", format_id="nuclei").findings == []


@pytest.mark.parametrize("bad", [None, "text", 5])
def test_non_bytes_input(bad):
    with pytest.raises(ParseError):
        parse(bad)
    with pytest.raises(ParseError):
        detect_format("x", bad)


def test_unknown_format_id():
    for format_id in ("nope", None, 3):
        with pytest.raises(ParseError):
            parse(b"[]", format_id=format_id)


# --------------------------------------------------------------------------- limits

def test_upload_limit(monkeypatch):
    monkeypatch.setattr(models, "MAX_UPLOAD_BYTES", 10)
    with pytest.raises(ParseError, match="upload limit"):
        parse(load("csv"))
    with pytest.raises(ParseError, match="upload limit"):
        detect_format("x.csv", load("csv"))


@pytest.mark.parametrize("format_id", list(FILES))
def test_finding_limit(monkeypatch, format_id):
    total = len(run(format_id).findings)
    monkeypatch.setattr(models, "MAX_FINDINGS", 0)
    empty = run(format_id)
    assert empty.findings == [] and empty.skipped >= total
    assert any("Only the first 0" in w for w in empty.warnings)
    if total > 1:
        monkeypatch.setattr(models, "MAX_FINDINGS", 1)
        assert len(run(format_id).findings) == 1


def test_text_caps_and_control_characters():
    entry = {"template-id": "t" * 1000, "matched-at": "https://h.example.test/" + "p" * 5000,
             "info": {"name": "n\x00\n" * 1000, "description": "d" * 100000, "remediation": "r" * 100000,
                      "classification": {"cvss-score": "nan"}},
             "response": "e" * 100000}
    result = parse(json.dumps(entry).encode(), format_id="nuclei")
    check_contract(result)
    (finding,) = result.findings
    assert "\x00" not in finding.title and "\n" not in finding.title
    assert finding.cvss_score is None
    assert len(finding.description) == models.MAX_TEXT


def test_long_blank_runs_do_not_stall():
    blanks = " " * 120000
    started = time.monotonic()
    parse(f'title,severity,target,cwe\nt,low,h,"x{blanks}y"\n'.encode(), format_id="csv")
    alert = {"name": "n", "desc": "x" + blanks + "y", "solution": "<" * 60000}
    parse(json.dumps({"site": [{"@name": "https://h.example.test", "alerts": [alert]}]}).encode(),
          format_id="zap")
    entry = {"template-id": "t", "matched-at": "h", "request": "Cookie: a\r\n" + "\r\n " * 20000}
    parse(json.dumps(entry).encode(), format_id="nuclei")
    assert time.monotonic() - started < 10


def test_warning_cap():
    data = b"title,severity,target\n" + b"".join(b",low,h%d\n" % i for i in range(200))
    result = parse(data, format_id="csv")
    assert result.skipped == 200 and len(result.warnings) <= 50
