"""Unit tests for the six newly-added connector adapters (Splunk, Microsoft Sentinel, Microsoft Defender, CrowdStrike Falcon, Palo Alto Networks, Fortinet) in
`siorf.purpleops.connectors.adapters`.

These are UNIT TESTS OF REQUEST CONSTRUCTION ONLY -- there is no real Splunk/Azure/CrowdStrike/PAN-OS/FortiOS instance in this environment to run against (see
`docs/phase6/PHASE_6_CONNECTOR_COMPATIBILITY_MATRIX.md`; the connectors are recorded as `"implemented_unverified"`, never `"verified"`). Each test replaces the adapter's `SafeHTTPClient`
with a `FakeHTTP` stub that records every call and returns canned responses, then asserts that the adapter built the right method, URL/path, query/body/form content and auth header for
each step of its documented, real vendor API flow. This file does NOT import `siorf.purpleops.connectors.service` (which pulls in `cryptography`, blocked by Windows Application Control in
this environment) -- it imports only the adapters module, which is pure `aiohttp`/stdlib and runs natively on Windows."""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from siorf.purpleops.connectors.adapters import (
    ADAPTERS,
    COMPATIBILITY,
    NOT_IMPLEMENTED,
    ConnectorError,
    CrowdStrikeFalconAdapter,
    FortinetAdapter,
    MicrosoftDefenderAdapter,
    MicrosoftSentinelAdapter,
    PaloAltoAdapter,
    SplunkAdapter,
)

pytestmark = pytest.mark.asyncio

TENANT = "11111111-2222-3333-4444-555555555555"
WORKSPACE = "66666666-7777-8888-9999-aaaaaaaaaaaa"
SINCE, UNTIL = 1_700_000_000.0, 1_700_003_600.0


class FakeResponse:
    def __init__(self, status_code=200, json_body=None, text_body=None, headers=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._json = json_body
        self.body = text_body.encode() if isinstance(text_body, str) else (text_body if text_body is not None else b"")

    def json(self):
        if self._json is None:
            raise ValueError("no json body queued")
        return self._json

    def text(self):
        return self.body.decode()


class FakeHTTP:
    """Drop-in for `SafeHTTPClient`: records every call and plays back queued responses in order."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    async def request(self, method, url, *, headers=None, json=None, data=None):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}), "json": json, "data": data})
        if not self.responses:
            raise AssertionError("FakeHTTP ran out of queued responses")
        return self.responses.pop(0)


def qs(url: str) -> dict:
    """Query parameters of a request URL/path, flattened to one value per key."""
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def fs(data: str) -> dict:
    """Form-encoded body, flattened the same way."""
    return {k: v[0] for k, v in parse_qs(data).items()}


# --------------------------------------------------------------------------------------------------------------------- registry


def test_the_six_vendors_moved_out_of_not_implemented_into_compatibility():
    vendors = ("splunk", "microsoft_sentinel", "microsoft_defender", "crowdstrike_falcon", "palo_alto", "fortinet")
    for v in vendors:
        assert v not in NOT_IMPLEMENTED, v
        assert v in ADAPTERS, v
        entry = COMPATIBILITY[v]
        assert entry["status"] == "implemented_unverified", (v, entry)
        assert entry["against"] is None, (v, entry)
        assert "note" in entry and entry["note"], v
        assert entry["status"] != "verified"


# --------------------------------------------------------------------------------------------------------------------- Splunk


async def test_splunk_validate_config_rejects_a_bad_index():
    with pytest.raises(ConnectorError):
        SplunkAdapter.validate_config({"base_url": "https://splunk.example.test:8089", "index": "Not A Valid Index"})
    cfg = SplunkAdapter.validate_config({"base_url": "https://splunk.example.test:8089", "index": "main"})
    assert cfg["index"] == "main"


async def test_splunk_search_creates_a_blocking_job_then_reads_results_with_a_bearer_header():
    cfg = SplunkAdapter.validate_config({"base_url": "https://splunk.example.test:8089", "index": "main"})
    a = SplunkAdapter(cfg, {"bearer_token": "tok-splunk"})
    a.http = FakeHTTP([
        FakeResponse(200, json_body={"sid": "job-1"}),
        FakeResponse(200, json_body={"results": [{"_time": "2023-11-14T22:13:20Z", "host": "h1", "action": "success"}]}),
    ])
    res = await a.search(None, SINCE, UNTIL, size=50)
    assert len(a.http.calls) == 2
    job_call = a.http.calls[0]
    assert job_call["method"] == "POST" and job_call["url"] == "/services/search/jobs"
    assert job_call["headers"]["Authorization"] == "Bearer tok-splunk"
    assert job_call["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    form = fs(job_call["data"])
    assert form["exec_mode"] == "blocking" and form["output_mode"] == "json"
    assert "index=main" in form["search"] and "| fields" in form["search"]
    results_call = a.http.calls[1]
    assert results_call["method"] == "GET" and results_call["url"].startswith("/services/search/jobs/job-1/results?")
    assert qs(results_call["url"])["count"] == "50"
    assert res["records"] == [{"_time": "2023-11-14T22:13:20Z", "host": "h1", "action": "success"}]


async def test_splunk_rejects_a_caller_supplied_query():
    cfg = SplunkAdapter.validate_config({"base_url": "https://splunk.example.test:8089"})
    a = SplunkAdapter(cfg, {"bearer_token": "t"})
    with pytest.raises(ConnectorError):
        await a.search("index=main | delete", SINCE, UNTIL)


# --------------------------------------------------------------------------------------------------------------------- Microsoft Defender


async def test_defender_validate_config_requires_a_tenant_guid():
    with pytest.raises(ConnectorError):
        MicrosoftDefenderAdapter.validate_config({"base_url": "https://graph.microsoft.com", "tenant_id": "not-a-guid"})
    cfg = MicrosoftDefenderAdapter.validate_config({"base_url": "https://graph.microsoft.com", "tenant_id": TENANT})
    assert cfg["tenant_id"] == TENANT


async def test_defender_construction_requires_both_oauth_secrets():
    cfg = MicrosoftDefenderAdapter.validate_config({"base_url": "https://graph.microsoft.com", "tenant_id": TENANT})
    with pytest.raises(ConnectorError):
        MicrosoftDefenderAdapter(cfg, {"client_id": "only-id"})


async def test_defender_fetches_an_azure_ad_token_then_queries_alerts_v2_with_a_bearer_header():
    cfg = MicrosoftDefenderAdapter.validate_config({"base_url": "https://graph.microsoft.com", "tenant_id": TENANT})
    a = MicrosoftDefenderAdapter(cfg, {"client_id": "cid", "client_secret": "csecret"})
    a.http = FakeHTTP([
        FakeResponse(200, json_body={"access_token": "tok-graph"}),
        FakeResponse(200, json_body={"value": [{"id": "a1", "createdDateTime": "2023-11-14T22:00:00Z", "category": "malware"}]}),
    ])
    res = await a.search(None, SINCE, UNTIL, size=10)
    assert len(a.http.calls) == 2
    token_call = a.http.calls[0]
    assert token_call["method"] == "POST" and token_call["url"] == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    assert "Authorization" not in token_call["headers"]
    form = fs(token_call["data"])
    assert form["grant_type"] == "client_credentials" and form["client_id"] == "cid" and form["client_secret"] == "csecret"
    assert form["scope"] == "https://graph.microsoft.com/.default"
    alerts_call = a.http.calls[1]
    assert alerts_call["method"] == "GET" and alerts_call["url"].startswith("/v1.0/security/alerts_v2?")
    assert alerts_call["headers"]["Authorization"] == "Bearer tok-graph"
    params = qs(alerts_call["url"])
    assert params["$top"] == "10" and "createdDateTime ge" in params["$filter"]
    assert res["records"] == [{"id": "a1", "createdDateTime": "2023-11-14T22:00:00Z", "category": "malware"}]


async def test_defender_token_endpoint_auth_failure_is_reported_as_auth_kind():
    cfg = MicrosoftDefenderAdapter.validate_config({"base_url": "https://graph.microsoft.com", "tenant_id": TENANT})
    a = MicrosoftDefenderAdapter(cfg, {"client_id": "cid", "client_secret": "wrong"})
    a.http = FakeHTTP([FakeResponse(401, json_body={"error": "invalid_client"})])
    with pytest.raises(ConnectorError) as exc:
        await a.search(None, SINCE, UNTIL)
    assert exc.value.kind == "auth"


async def test_defender_never_follows_a_nextlink_to_a_different_host():
    cfg = MicrosoftDefenderAdapter.validate_config({"base_url": "https://graph.microsoft.com", "tenant_id": TENANT})
    a = MicrosoftDefenderAdapter(cfg, {"client_id": "cid", "client_secret": "csecret"})
    a.http = FakeHTTP([
        FakeResponse(200, json_body={"access_token": "tok-graph"}),
        FakeResponse(200, json_body={"value": [], "@odata.nextLink": "https://evil.example.test/steal"}),
    ])
    res = await a.search(None, SINCE, UNTIL)
    assert res["next"] is None


# --------------------------------------------------------------------------------------------------------------------- Microsoft Sentinel


async def test_sentinel_validate_config_requires_a_workspace_guid():
    with pytest.raises(ConnectorError):
        MicrosoftSentinelAdapter.validate_config({"base_url": "https://api.loganalytics.io", "tenant_id": TENANT, "workspace_id": "nope"})
    cfg = MicrosoftSentinelAdapter.validate_config({"base_url": "https://api.loganalytics.io", "tenant_id": TENANT, "workspace_id": WORKSPACE})
    assert cfg["workspace_id"] == WORKSPACE


async def test_sentinel_queries_the_securityalert_table_with_a_fixed_kql_string():
    cfg = MicrosoftSentinelAdapter.validate_config({"base_url": "https://api.loganalytics.io", "tenant_id": TENANT, "workspace_id": WORKSPACE})
    a = MicrosoftSentinelAdapter(cfg, {"client_id": "cid", "client_secret": "csecret"})
    a.http = FakeHTTP([
        FakeResponse(200, json_body={"access_token": "tok-la"}),
        FakeResponse(200, json_body={"tables": [{"columns": [{"name": "TimeGenerated"}, {"name": "AlertName"}], "rows": [["2023-11-14T22:00:00Z", "x"]]}]}),
    ])
    res = await a.search(None, SINCE, UNTIL, size=5)
    token_call, query_call = a.http.calls
    assert token_call["url"] == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    assert fs(token_call["data"])["scope"] == "https://api.loganalytics.io/.default"
    assert query_call["method"] == "POST" and query_call["url"] == f"/v1/workspaces/{WORKSPACE}/query"
    assert query_call["headers"]["Authorization"] == "Bearer tok-la"
    kql = query_call["json"]["query"]
    assert kql.startswith("SecurityAlert | where TimeGenerated") and "take 5" in kql and "order by TimeGenerated" in kql
    assert res["records"] == [{"TimeGenerated": "2023-11-14T22:00:00Z", "AlertName": "x"}]


async def test_sentinel_rejects_a_caller_supplied_query():
    cfg = MicrosoftSentinelAdapter.validate_config({"base_url": "https://api.loganalytics.io", "tenant_id": TENANT, "workspace_id": WORKSPACE})
    a = MicrosoftSentinelAdapter(cfg, {"client_id": "cid", "client_secret": "csecret"})
    with pytest.raises(ConnectorError):
        await a.search("SecurityAlert | take 100000", SINCE, UNTIL)


# --------------------------------------------------------------------------------------------------------------------- CrowdStrike Falcon


async def test_crowdstrike_authenticates_then_lists_then_fetches_alert_detail():
    cfg = CrowdStrikeFalconAdapter.validate_config({"base_url": "https://api.crowdstrike.com"})
    a = CrowdStrikeFalconAdapter(cfg, {"client_id": "cid", "client_secret": "csecret"})
    a.http = FakeHTTP([
        FakeResponse(200, json_body={"access_token": "tok-cs"}),
        FakeResponse(200, json_body={"resources": ["id1", "id2"], "meta": {"pagination": {"total": 2}}}),
        FakeResponse(200, json_body={"resources": [{"id": "id1", "severity_name": "High"}, {"id": "id2", "severity_name": "Low"}]}),
    ])
    res = await a.search(None, SINCE, UNTIL, size=2)
    token_call, list_call, detail_call = a.http.calls
    assert token_call["url"] == "/oauth2/token"
    assert fs(token_call["data"]) == {"client_id": "cid", "client_secret": "csecret"}
    assert list_call["method"] == "GET" and list_call["url"].startswith("/alerts/queries/alerts/v2?")
    assert list_call["headers"]["Authorization"] == "Bearer tok-cs"
    params = qs(list_call["url"])
    assert params["limit"] == "2" and "created_timestamp" in params["filter"]
    assert detail_call["method"] == "POST" and detail_call["url"] == "/alerts/entities/alerts/v2"
    assert detail_call["json"] == {"ids": ["id1", "id2"]}
    assert res["records"] == [{"id": "id1", "severity_name": "High"}, {"id": "id2", "severity_name": "Low"}]
    assert res["total"] == 2


async def test_crowdstrike_empty_alert_list_skips_the_detail_call():
    cfg = CrowdStrikeFalconAdapter.validate_config({"base_url": "https://api.crowdstrike.com"})
    a = CrowdStrikeFalconAdapter(cfg, {"client_id": "cid", "client_secret": "csecret"})
    a.http = FakeHTTP([FakeResponse(200, json_body={"access_token": "tok-cs"}), FakeResponse(200, json_body={"resources": []})])
    res = await a.search(None, SINCE, UNTIL)
    assert res["records"] == [] and len(a.http.calls) == 2


# --------------------------------------------------------------------------------------------------------------------- Palo Alto Networks


async def test_palo_alto_uses_the_x_pan_key_header_not_authorization():
    cfg = PaloAltoAdapter.validate_config({"base_url": "https://panos.example.test", "log_type": "threat"})
    a = PaloAltoAdapter(cfg, {"api_key": "pan-key-123"})
    assert a.headers == {"Accept": "application/xml", "X-PAN-KEY": "pan-key-123"}
    assert "Authorization" not in a.headers


async def test_palo_alto_validate_config_rejects_an_unknown_log_type():
    with pytest.raises(ConnectorError):
        PaloAltoAdapter.validate_config({"base_url": "https://panos.example.test", "log_type": "not-a-real-type"})


async def test_palo_alto_runs_the_async_log_job_then_polls_until_finished():
    cfg = PaloAltoAdapter.validate_config({"base_url": "https://panos.example.test", "log_type": "threat"})
    a = PaloAltoAdapter(cfg, {"api_key": "pan-key-123"})
    a.http = FakeHTTP([
        FakeResponse(200, text_body='<response status="success"><result><job>42</job></result></response>'),
        FakeResponse(200, text_body='<response status="success"><result><job>42</job><status>ACT</status></result></response>'),
        FakeResponse(200, text_body=(
            '<response status="success"><result><job>42</job><status>FIN</status><log><logs>'
            '<entry logid="1"><src>1.2.3.4</src><dst>5.6.7.8</dst><action>deny</action><rule>r1</rule>'
            '<time_generated>2024/01/15 10:30:00</time_generated></entry></logs></log></result></response>'
        )),
    ])
    res = await a.search(None, SINCE, UNTIL, size=100)
    start_call = a.http.calls[0]
    assert start_call["method"] == "GET" and start_call["url"].startswith("/api/?")
    assert start_call["headers"]["X-PAN-KEY"] == "pan-key-123"
    params = qs(start_call["url"])
    assert params["type"] == "log" and params["log-type"] == "threat"
    assert len(a.http.calls) == 3   # start + one ACT poll + the FIN poll
    poll_params = qs(a.http.calls[1]["url"])
    assert poll_params["action"] == "get" and poll_params["job-id"] == "42"
    assert res["records"] == [{"logid": "1", "src": "1.2.3.4", "dst": "5.6.7.8", "action": "deny", "rule": "r1", "time_generated": "2024/01/15 10:30:00"}]


async def test_palo_alto_gives_up_after_bounded_polling():
    cfg = PaloAltoAdapter.validate_config({"base_url": "https://panos.example.test", "log_type": "threat"})

    async def fast_sleep(*_a, **_k):
        return None

    a = PaloAltoAdapter(cfg, {"api_key": "pan-key-123"}, sleep=fast_sleep)
    responses = [FakeResponse(200, text_body='<response status="success"><result><job>42</job></result></response>')]
    responses += [FakeResponse(200, text_body='<response status="success"><result><status>ACT</status></result></response>') for _ in range(a.MAX_POLLS)]
    a.http = FakeHTTP(responses)
    with pytest.raises(ConnectorError) as exc:
        await a.search(None, SINCE, UNTIL)
    assert exc.value.kind == "unreachable"


# --------------------------------------------------------------------------------------------------------------------- Fortinet


async def test_fortinet_uses_a_bearer_token_and_builds_the_monitor_log_path():
    cfg = FortinetAdapter.validate_config({"base_url": "https://fortigate.example.test", "log_type": "traffic"})
    a = FortinetAdapter(cfg, {"bearer_token": "forti-tok"})
    assert a.headers["Authorization"] == "Bearer forti-tok"
    a.http = FakeHTTP([FakeResponse(200, json_body={"status": "success", "results": [{"srcip": "1.2.3.4", "dstip": "5.6.7.8", "action": "accept"}]})])
    res = await a.search(None, SINCE, UNTIL, size=50)
    call = a.http.calls[0]
    assert call["method"] == "GET" and call["url"].startswith("/api/v2/monitor/log/traffic/select?")
    assert call["headers"]["Authorization"] == "Bearer forti-tok"
    params = qs(call["url"])
    assert params["rows"] == "50" and "time==" in params["filter"]
    assert res["records"] == [{"srcip": "1.2.3.4", "dstip": "5.6.7.8", "action": "accept"}]


async def test_fortinet_validate_config_rejects_an_unknown_log_type():
    with pytest.raises(ConnectorError):
        FortinetAdapter.validate_config({"base_url": "https://fortigate.example.test", "log_type": "not-a-real-type"})


async def test_fortinet_a_non_success_status_is_an_error_not_silently_accepted():
    cfg = FortinetAdapter.validate_config({"base_url": "https://fortigate.example.test", "log_type": "traffic"})
    a = FortinetAdapter(cfg, {"bearer_token": "forti-tok"})
    a.http = FakeHTTP([FakeResponse(200, json_body={"status": "error", "http_status": 400})])
    with pytest.raises(ConnectorError):
        await a.search(None, SINCE, UNTIL)
