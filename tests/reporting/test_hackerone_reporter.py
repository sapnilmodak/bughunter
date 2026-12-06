"""HackerOne drafts: real Finding model, shell-safe curl, redaction, and the export route."""
import asyncio
import shlex
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.routers import workbench
from siorf.core.models import Finding
from siorf.reporting.hackerone_reporter import MAX_FINDINGS, HackerOneReporter

R = HackerOneReporter()
EVIL = "';touch /tmp/pwned;'$(id)`id`\n--next"


def _finding(**kw):
    base = dict(vulnerability="sqli", endpoint="https://t.example/api?id=1&x=2", parameter="id", payload=EVIL,
                confidence=0.9, evidence={"match": "SQL syntax error"}, severity="high")
    base.update(kw)
    return Finding(**base)


def test_real_finding_dataclass_produces_a_full_draft():
    report = R.generate_report(_finding())
    md = report.to_markdown()
    assert report.severity == "High" and report.weakness == "sqli"
    assert "https://t.example/api" in md and "SQL syntax error" in md and "90%" in md
    assert "not established by the scanner" in md.lower()


def test_get_curl_keeps_payload_inside_one_argument():
    argv = shlex.split(R.build_curl(_finding()))
    assert argv[0] == "curl" and argv[-1].startswith("https://t.example/api?x=2&id=")
    assert len(argv) == 4  # curl --globoff -i URL


@pytest.mark.parametrize("parameter", ["q", ""])
def test_post_curl_quotes_payload_and_never_reads_files(parameter):
    argv = shlex.split(R.build_curl(_finding(method="POST", parameter=parameter, payload="@/etc/passwd " + EVIL)))
    flag = "--data-urlencode" if parameter else "--data-raw"
    value = argv[argv.index(flag) + 1]
    assert value.endswith(EVIL) and (value.startswith("q=@") if parameter else value.startswith("@"))
    assert argv[-1] == "https://t.example/api?id=1&x=2"


def test_evil_url_and_headers_stay_quoted_and_credentials_are_masked():
    finding = {"vulnerability": "x", "endpoint": "https://user:pw@t.example/a';id;'?api_key=s3cretvalue",
               "request": {"headers": {"Authorization": "Bearer abcdefghijkl", "X-Note": "a'\r\nX-Evil: 1",
                                       "@/etc/passwd": "v"}}}
    command = R.build_curl(finding)
    argv = shlex.split(command)
    assert argv[-1] == "https://t.example/a';id;'?api_key=REDACTED"
    assert "Authorization: REDACTED" in argv and "X-Note: a' X-Evil: 1" in argv
    assert "abcdefghijkl" not in command and "s3cretvalue" not in command and "/etc/passwd" not in command


@pytest.mark.parametrize("finding", [
    {"endpoint": "src/app.py"}, {"endpoint": "https://t.example/", "method": "GET;id"},
    {"endpoint": "-o/tmp/x"}, {},
])
def test_no_curl_when_no_http_request_can_be_derived(finding):
    assert R.build_curl(finding) == ""
    assert "add your own proof of concept" in R.generate_report(finding).to_markdown()


def test_secrets_in_evidence_are_redacted_and_fences_cannot_be_closed():
    md = R.generate_report({"vulnerability": "leak", "evidence": {
        "api_key": "topsecretvalue1", "body": "```\n# injected\nSet-Cookie: sid=cookievalue123\nAKI\x41ABCDEFGHIJKLMNOP"}}).to_markdown()
    for secret in ("topsecretvalue1", "cookievalue123", "AKI\x41ABCDEFGHIJKLMNOP"):
        assert secret not in md
    text = R.generate_report({"vulnerability": "v", "evidence": "x ```` y"}).to_markdown()
    assert "`````\nx ```` y\n`````" in text


def test_export_is_bounded():
    out = R.export("s1", [(i, {"vulnerability": f"v{i}"}) for i in range(MAX_FINDINGS + 5)])
    assert out["truncated"] and out["included_count"] == MAX_FINDINGS and out["finding_count"] == MAX_FINDINGS + 5


def _service(**kw):
    return SimpleNamespace(**kw)


def test_route_whole_scan_and_single_finding(monkeypatch):
    row = {"vulnerability": "xss", "endpoint": "https://t.example/s", "severity": "low"}
    get_finding = AsyncMock(return_value=row)
    monkeypatch.setattr(workbench, "scan_service", _service(
        get_findings=AsyncMock(return_value=[row, row]), get_finding=get_finding))
    user = {"user_id": "u1"}
    full = asyncio.run(workbench.export_hackerone_markdown("s1", current_user=user))
    assert full["success"] and full["finding_count"] == 2 and "Draft only" in full["markdown"]
    one = asyncio.run(workbench.export_hackerone_markdown("s1", finding_index=1, current_user=user))
    assert [f["finding_index"] for f in one["findings"]] == [1]
    get_finding.assert_awaited_once_with("s1", 1, requesting_user=user)


def test_route_hides_findings_the_caller_cannot_see(monkeypatch):
    monkeypatch.setattr(workbench, "scan_service", _service(get_finding=AsyncMock(return_value=None)))
    with pytest.raises(HTTPException) as err:
        asyncio.run(workbench.export_hackerone_markdown("s1", finding_index=0, current_user={}))
    assert err.value.status_code == 404
