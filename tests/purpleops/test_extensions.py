"""Signed and compressed ingestion, campaign profile enforcement, module result and agent result links, scenario templates, notifications, upkeep, policy-change trigger and SIEM query rules."""
import gzip
import hashlib
import hmac
import json
import time

import pytest

from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.connectors.adapters import ConnectorError, ElasticsearchAdapter
from siorf.purpleops.validation.definition import clean_definition
from siorf.purpleops.validation.templates import TEMPLATES
from siorf.purpleops.validation.definition import SCENARIO_CATEGORIES
from tests.campaigns.conftest import ADMIN, APPR1, LEAD, OP
from tests.purpleops.test_ops_api import ADM, G, OPR, Q, T, client  # noqa: F401  (fixture)
from tests.purpleops.test_workflow import definition, env, event, provider, refused, run, scenario, send  # noqa: F401  (fixtures)

pytestmark = pytest.mark.asyncio


async def test_templates_cover_every_category_and_must_be_completed(env):
    assert sorted({t["category"] for t in TEMPLATES}) == sorted(SCENARIO_CATEGORIES)
    for t in TEMPLATES:
        clean_definition(t["definition"])
    t = TEMPLATES[0]
    s = await env.p.validations.create_scenario("w1", LEAD, "from-template", t["name"], t["category"], t["objective"], t["definition"])
    await refused(env.p.validations.decide_scenario("w1", APPR1, s["scenario_id"], "approve"), 422)
    done = json.loads(json.dumps(t["definition"]).replace("REPLACE_TEST_ACCOUNT", "svc_test").replace("REPLACE_WITH_RULE_ID", "R-1"))
    s2 = await env.p.validations.create_scenario("w1", LEAD, "from-template", t["name"], t["category"], t["objective"], done)
    assert (await env.p.validations.decide_scenario("w1", APPR1, s2["scenario_id"], "approve"))["status"] == "approved"


async def test_campaign_profile_is_enforced(env):
    e = env
    detect = await scenario(e)
    prevent = await scenario(e, "fw", expected={"prevention": {"category": "firewall", "match": {"dst_ip": "192.0.2.1"}}}, attack_techniques=["T9002"])

    async def profile(kind, **config):
        await e.p.validations.set_campaign_profile("w1", LEAD, e.cid, kind, config)

    def make(s, **kw):
        return e.p.validations.create("w1", OP, e.cid, s["scenario_id"], "example.com", [e.control], **kw)
    await profile("prevention_validation")
    await refused(make(detect), 409)
    assert await make(prevent)
    await profile("detection_validation", scenario_ids=[detect["scenario_id"]])
    await refused(make(prevent), 409)
    assert await make(detect)
    await profile("detection_validation", control_ids=[], technique_ids=["T9002"])
    await refused(make(detect), 409)
    other = await e.p.controls.create("w1", ADMIN, {"name": "edr", "category": "siem", "vendor": "v", "product": "p"})
    await profile("detection_validation", control_ids=[other["control_id"]])
    await refused(make(detect), 409)
    for kind in ("remediation_verification", "continuous_validation"):
        await profile(kind)
        await refused(make(detect), 409)
    assert await make(detect, schedule_id="s1"), "a scheduled run belongs in a continuous validation campaign"


async def test_external_module_needs_a_real_result_of_this_campaign(env):
    e = env
    s = await scenario(e, "ext", method={"kind": "external_module", "instructions": "run the approved 4C module"})
    from siorf.validation.service import ValidationService
    await ValidationService(e.p.cg).ensure_schema()

    def make(**kw):
        return e.p.validations.create("w1", OP, e.cid, s["scenario_id"], "example.com", [e.control], **kw)
    await refused(make(), 422)
    await refused(make(module_result_id="nope"), 404)
    cols = "result_id,workspace_id,campaign_id,asset_id,module_id,module_version,manifest_sha256,execution_environment,started_at,ended_at,status,verification_level,confidence,preconditions,cleanup_status,executed_by,correlation_id"
    for rid, campaign, status in (("ok", e.cid, "VALIDATED"), ("failed", e.cid, "EXECUTION_FAILED"), ("foreign", "another-campaign", "VALIDATED")):
        await e.p.db.execute(f"INSERT INTO vm_results ({cols}) VALUES ({','.join('?' * 17)})", (rid, "w1", campaign, "a1", "m", "1", "x", "lab", 1.0, 2.0, status, "inconclusive", "low", "[]", "done", "op", "c" + rid))
    await refused(make(module_result_id="failed"), 409)
    await refused(make(module_result_id="foreign"), 404)
    assert (await make(module_result_id="ok"))["module_result_id"] == "ok"
    await refused(e.p.validations.create("w1", OP, e.cid, (await scenario(e))["scenario_id"], "example.com", [e.control], module_result_id="ok"), 422)


async def test_agent_results_become_correlatable_events(env):
    e = env
    from siorf.agentfleet import schema as af
    for stmt in af.DDL if hasattr(af, "DDL") else af.TABLES:
        await e.p.db.execute(stmt)
    now = e.clock()
    await e.p.db.execute("INSERT INTO af_tasks (task_id,workspace_id,campaign_id,agent_id,asset_id,capability_id,capability_version,capability_sha256,params,status,requested_by,auth_context,not_after,created_at,correlation_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         ("t1", "w1", e.cid, "ag1", "asset-9", "host.os_inventory", "1.0.0", "x", "{}", "succeeded", "op", "{}", now + 60, now, "c1"))
    await e.p.db.execute("INSERT INTO af_task_results (result_id,workspace_id,task_id,agent_id,status,output,output_sha256,signature,received_at) VALUES (?,?,?,?,?,?,?,?,?)", ("res1", "w1", "t1", "ag1", "succeeded", json.dumps({"os": "linux", "api_key": "zzz"}), "h", "s", now))
    out = await e.p.telemetry.import_agent_results("w1", e.src, e.cid, 0)
    assert out["accepted"] == 1 and (await e.p.telemetry.import_agent_results("w1", e.src, e.cid, 0))["duplicates"] == 1
    ev = (await e.p.telemetry.search("w1", {"source_event_id": "res1"}))["items"][0]
    assert ev["asset_id"] == "asset-9" and ev["event_type"] == "agent.host.os_inventory" and ev["outcome"] == "success"
    assert "zzz" not in json.dumps(await e.p.telemetry.get_event("w1", ev["event_id"]))
    assert (await e.p.telemetry.import_agent_results("w1", e.src, "other-campaign", 0))["received"] == 0


async def test_notifications_upkeep_and_policy_change(env):
    e = env
    manual = await scenario(e)
    s = await e.p.schedules.create("w1", OP, "on policy change", e.cid, manual["scenario_id"], "example.com", "on_change", [e.control], triggers=["policy_change"])
    await e.p.schedules.approve("w1", LEAD, s["schedule_id"])
    assert await e.p.schedules.trigger("w1", "policy_change") == 1
    assert [r["outcome"] for r in await e.p.schedules.run_due()] == ["awaiting_analyst"]
    notes = await e.p.db.fetchall("SELECT user_id, title FROM notifications WHERE type='purple_schedule'")
    assert sorted(n["user_id"] for n in notes) == ["lead", "op"] and "awaiting analyst" in notes[0]["title"]
    v = await run(e, manual)
    await send(e, event(e))
    await e.p.validations.evaluate("w1", OP, v["validation_id"], close_window=True)
    e.clock.advance(91 * 86400)
    await e.p.maintenance()
    assert "stale_validation" in [g["category"] for g in (await e.p.gaps.list("w1"))["items"]]


async def test_siem_query_rules_are_tested_against_a_recorded_window(env):
    e = env
    seen = []

    async def runner(ws, actor, connector_id, language, query, since, until):
        seen.append((connector_id, language, since, until))
        return 3 if since < 100 else 0
    e.p.rules.query_runner = runner
    r = await e.p.rules.create("w1", LEAD, "esql rule", "esql", "from logs | where a == 1")
    rid = r["rule_id"]

    async def ok(content):
        return {"engine": "test", "metadata": {}}
    await e.p.rules.validate("w1", LEAD, rid, ok)
    await e.p.rules.review("w1", APPR1, rid, "approve")
    await refused(e.p.rules.add_case("w1", LEAD, rid, "bad", "match", "query_window", {"since": 1}), 422)
    await refused(e.p.rules.add_case("w1", LEAD, rid, "bad", "match", "events", []), 422)
    await e.p.rules.add_case("w1", LEAD, rid, "attack window", "match", "query_window", {"connector_id": "c", "since": 10, "until": 20})
    await e.p.rules.add_case("w1", LEAD, rid, "quiet window", "no_match", "query_window", {"connector_id": "c", "since": 1000, "until": 2000})
    out = await e.p.rules.run_tests("w1", LEAD, rid)
    assert out["passed"] and out["lifecycle"] == "tested" and [x[1] for x in seen] == ["esql", "esql"]


@pytest.mark.parametrize("query", ["from other | limit 1", "from logs, .secret | limit 1", "from logs* | limit 1", "row a = 1", "show info", "from logs | enrich p on a", "from logs | LOOKUP JOIN x ON a", "from logs /* x */ | limit 1", ""])
async def test_esql_is_held_to_the_configured_index(query):
    a = ElasticsearchAdapter({"base_url": "http://es.example", "index": "logs", "time_field": "@timestamp"}, {})
    with pytest.raises(ConnectorError):
        a._esql(query)


async def test_esql_accepts_the_configured_index():
    a = ElasticsearchAdapter({"base_url": "http://es.example", "index": "logs,alerts-*", "time_field": "@timestamp"}, {})
    for q in ('from logs | where msg == "see | enrich" | limit 2', "FROM logs, alerts-* METADATA _id | limit 1"):
        assert a._esql(q) == q


def test_signed_and_compressed_ingestion(client, monkeypatch):  # noqa: F811
    src = client.post(f"{T}/telemetry/sources", json={"name": "signed", "format": "generic", "require_signature": True}, headers=ADM, params=Q).json()
    assert src["signing_secret"] and src["require_signature"]
    assert src["signing_secret"] not in client.get(f"{T}/telemetry/sources", headers=OPR, params=Q).text
    url = f"{G}/{src['source_id']}"
    body = json.dumps([{"timestamp": time.time(), "category": "dns", "source_event_id": "s1"}]).encode()

    def sign(data, ts, secret=src["signing_secret"]):
        return {"X-Ingest-Token": src["token"], "X-Ingest-Timestamp": str(ts), "X-Ingest-Signature": "sha256=" + hmac.new(secret.encode(), f"{ts}.".encode() + data, hashlib.sha256).hexdigest()}
    now = int(time.time())
    assert client.post(url, content=body, headers={"X-Ingest-Token": src["token"]}).status_code == 401
    assert client.post(url, content=body, headers=sign(body, now, "wrong")).status_code == 401
    assert client.post(url, content=body, headers=sign(body, now - 1000)).status_code == 401, "an old signature is refused"
    assert client.post(url, content=body + b" ", headers=sign(body, now)).status_code == 401, "a changed body is refused"
    assert client.post(url, content=body, headers=sign(body, now)).json()["accepted"] == 1
    packed = gzip.compress(body.replace(b"s1", b"s2"))
    assert client.post(url, content=packed, headers={**sign(packed, now), "Content-Encoding": "gzip"}).json()["accepted"] == 1
    bomb = gzip.compress(b"[" + b" " * (40 * 1024 * 1024) + b"]")
    assert client.post(url, content=bomb, headers={**sign(bomb, now), "Content-Encoding": "gzip"}).status_code == 413
    junk = b"not gzip"
    assert client.post(url, content=junk, headers={**sign(junk, now), "Content-Encoding": "gzip"}).status_code == 422
    rotated = client.post(f"{T}/telemetry/sources/{src['source_id']}/rotate-token", headers=ADM, params=Q).json()
    assert rotated["signing_secret"] != src["signing_secret"]
    assert client.post(url, content=body, headers=sign(body, now)).status_code == 401
    assert client.get(f"{T}/validation-scenario-templates", headers=OPR).json()["items"]
