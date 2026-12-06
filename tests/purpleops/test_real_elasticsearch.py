"""The Elasticsearch connector against a REAL cluster with security and TLS: read-only user, health, sync, and Lucene / ES|QL / EQL rules validated and tested on recorded data.
Skipped unless E2E_ELASTIC_URL, E2E_ELASTIC_CA and E2E_ELASTIC_PASSWORD are set. The documents are synthetic."""
import base64
import json
import os
import ssl
import time
import urllib.error
import urllib.request
import uuid

import pytest

URL, CA, PW = (os.getenv(k) for k in ("E2E_ELASTIC_URL", "E2E_ELASTIC_CA", "E2E_ELASTIC_PASSWORD"))
if not (URL and CA and PW):
    pytest.skip("set E2E_ELASTIC_URL, E2E_ELASTIC_CA and E2E_ELASTIC_PASSWORD", allow_module_level=True)

from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.platform import PurplePlatform
from tests.campaigns.conftest import ADMIN, APPR1, LEAD

pytestmark = pytest.mark.asyncio
RUN = uuid.uuid4().hex[:8]
INDEX, OTHER, READER, READER_PW = f"logs-{RUN}", f"secret-{RUN}", f"reader_{RUN}", "Reader-Pw-" + RUN


def call(method, path, body=None, user="elastic", password=None):
    req = urllib.request.Request(URL + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"{user}:{password or PW}".encode()).decode()})
    try:
        with urllib.request.urlopen(req, context=ssl.create_default_context(cafile=CA), timeout=60) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + "Z"


@pytest.fixture(scope="module")
def cluster():
    kw = {"type": "keyword"}
    mapping = {"mappings": {"properties": {"@timestamp": {"type": "date"}, "event": {"properties": {"category": kw, "outcome": kw, "id": kw}}, "host": {"properties": {"name": kw}},
                                           "user": {"properties": {"name": kw}}, "process": {"properties": {"name": kw}}}}}
    base = time.time() - 3600
    for index in (INDEX, OTHER):
        assert call("PUT", f"/{index}", mapping)[0] == 200
    for n, (cat, outcome, user) in enumerate([("authentication", "failure", "svc_a")] * 3 + [("authentication", "success", "alice"), ("process", "success", "alice")]):
        doc = {"@timestamp": iso(base + n), "event": {"category": cat, "outcome": outcome, "id": f"e{n}"}, "host": {"name": "web01"}, "user": {"name": user}, "process": {"name": "cmd"}}
        assert call("POST", f"/{INDEX}/_doc?refresh=true", doc)[0] == 201
    assert call("PUT", f"/_security/role/{READER}", {"cluster": ["monitor"], "indices": [{"names": [INDEX], "privileges": ["read", "view_index_metadata"]}]})[0] == 200
    assert call("PUT", f"/_security/user/{READER}", {"password": READER_PW, "roles": [READER]})[0] == 200
    yield base
    for index in (INDEX, OTHER):
        call("DELETE", f"/{index}")
    call("DELETE", f"/_security/user/{READER}")
    call("DELETE", f"/_security/role/{READER}")


async def test_elasticsearch_connector_and_query_rules(cluster, db, svc, monkeypatch):
    base = cluster
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "t0FyR0xq3l1xJ9n8c0m5m2k8w3c1n7y4Q2b6s8d0f1A=")
    monkeypatch.setenv("OUTBOUND_ALLOWED_PRIVATE_NETWORKS", "172.16.0.0/12,192.168.0.0/16,10.0.0.0/8")
    p = PurplePlatform(db, campaigns=svc)
    await p.ensure_schema()
    control = (await p.controls.create("w1", ADMIN, {"name": "elastic", "category": "siem", "vendor": "Elastic", "product": "Elasticsearch"}))["control_id"]
    conn = await p.connectors.create("w1", ADMIN, "es", "elasticsearch", {"base_url": URL, "index": INDEX, "ca_pem": open(CA).read()}, {"username": READER, "password": READER_PW}, control)
    cid = conn["connector_id"]
    t = await p.connectors.test("w1", ADMIN, cid)
    assert t["health"] == "healthy" and t["version"].startswith("8.15"), t
    f = await p.connectors.fields("w1", ADMIN, cid, ["user.name", "nope"])
    assert "user.name" in f["available"] and f["missing"] == ["nope"]
    synced = await p.connectors.sync("w1", ADMIN, cid, since=base - 60)
    assert (synced["accepted"], synced["rejected"], synced["complete"]) == (5, 0, True), synced
    assert (await p.connectors.sync("w1", ADMIN, cid, since=base - 60))["duplicates"] == 5

    window = {"since": base - 60, "until": base + 600}
    quiet = {"since": base - 86400, "until": base - 7200}
    cases = {
        "opensearch": ('event.category:authentication AND event.outcome:failure AND user.name:svc_*', "event.category:(", "opensearch"),
        "esql": (f'from {INDEX} | where event.outcome == "failure" and starts_with(user.name, "svc_") | keep user.name', f"from {INDEX} | where nosuchfield == 1", "esql"),
        "eql": ('authentication where event.outcome == "failure" and user.name : "svc_*"', "authentication where nosuchfield ==", "eql"),
    }
    languages = {"opensearch": "lucene", "esql": "esql", "eql": "eql"}
    for fmt, (good, bad, _) in cases.items():
        language = languages[fmt]
        assert (await p.connectors.validate_query("w1", ADMIN, cid, good, language))["valid"], fmt
        refused = await p.connectors.validate_query("w1", ADMIN, cid, bad, language)
        assert refused["valid"] is False and refused["errors"], (fmt, refused)
        assert await p.connectors.count_matches("w1", ADMIN, cid, language, good, **window) == 3, fmt
        assert await p.connectors.count_matches("w1", ADMIN, cid, language, good, **quiet) == 0, fmt
        rule = (await p.rules.create("w1", LEAD, f"{fmt} failed logons", fmt, good))["rule_id"]

        async def check(content, language=language):
            r = await p.connectors.validate_query("w1", ADMIN, cid, content, language)
            assert r["valid"], r
            return {"engine": "Elasticsearch", "metadata": {}}
        assert (await p.rules.validate("w1", LEAD, rule, check))["valid"]
        await p.rules.review("w1", APPR1, rule, "approve")
        await p.rules.add_case("w1", LEAD, rule, "recorded failures", "match", "query_window", {"connector_id": cid, **window})
        await p.rules.add_case("w1", LEAD, rule, "quiet period", "no_match", "query_window", {"connector_id": cid, **quiet})
        run = await p.rules.run_tests("w1", LEAD, rule)
        assert run["passed"] and run["lifecycle"] == "tested", run

    # more than one page, including many records with the same timestamp
    lines = []
    for n in range(450):
        lines += [json.dumps({"index": {"_index": INDEX}}), json.dumps({"@timestamp": iso(base + 100 + n // 100), "event": {"category": "process", "outcome": "success", "id": f"bulk{n}"}, "host": {"name": "web02"}})]
    req = urllib.request.Request(f"{URL}/_bulk?refresh=true", method="POST", data=("\n".join(lines) + "\n").encode(),
                                 headers={"Content-Type": "application/x-ndjson", "Authorization": "Basic " + base64.b64encode(f"elastic:{PW}".encode()).decode()})
    with urllib.request.urlopen(req, context=ssl.create_default_context(cafile=CA), timeout=60) as r:
        assert json.loads(r.read())["errors"] is False
    many = await p.connectors.sync("w1", ADMIN, cid, since=base - 60)
    assert (many["pages"], many["accepted"], many["duplicates"], many["complete"]) == (3, 450, 5, True), many
    assert (await p.telemetry.search("w1", {"host": "web02"}))["total"] == 450

    # the query cannot leave the configured index, in the platform and in the cluster
    with pytest.raises(IntelligenceError) as x:
        await p.connectors.count_matches("w1", ADMIN, cid, "esql", f"from {OTHER} | limit 1", **window)
    assert x.value.status_code == 422
    assert call("POST", "/_query", {"query": f"from {OTHER} | limit 1"}, user=READER, password=READER_PW)[0] in (400, 403), "the role cannot read it either"
    assert call("POST", f"/{INDEX}/_doc", {"a": 1}, user=READER, password=READER_PW)[0] == 403, "read-only"
    await p.connectors.update("w1", ADMIN, cid, (await p.connectors.get("w1", cid))["row_version"], secrets={"username": READER, "password": "wrong"})
    with pytest.raises(IntelligenceError) as x:
        await p.connectors.test("w1", ADMIN, cid)
    assert "401" in str(x.value) and "wrong" not in str(x.value)
