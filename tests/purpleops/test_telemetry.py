"""Telemetry normalization, redaction, ingestion, dead letters, backpressure, retention and the control registry. All records are synthetic fixtures."""
import json

import pytest
import pytest_asyncio

from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.controls import ControlService
from siorf.purpleops.telemetry.normalize import Rejected, normalize
from siorf.purpleops.telemetry.redact import MASK, redact
from siorf.purpleops.telemetry.service import MAX_ATTEMPTS, TelemetryService
from tests.purpleops.conftest import ADMIN

pytestmark = pytest.mark.asyncio
NOW = 1_800_000_000.0


@pytest_asyncio.fixture
async def svc(db, clock):
    t = TelemetryService(db, clock=clock)
    await t.ensure_schema()
    return t


@pytest_asyncio.fixture
async def controls(db, clock):
    c = ControlService(db, clock=clock)
    await c.ensure_schema()
    return c


def ev(i, clock_now, **kw):
    return {"source_event_id": f"e{i}", "category": "authentication", "event_type": "logon", "timestamp": clock_now - 10, "host": "web01", "outcome": "failed", **kw}


SAMPLES = {
    "ecs": ({"@timestamp": "2027-01-10T10:00:00.123456789Z", "event": {"category": ["authentication"], "outcome": "failure", "id": "x1"}, "host": {"name": "h1"}, "user": {"name": "u1"}}, "authentication"),
    "suricata_eve": ({"timestamp": "2027-01-10T10:00:00.000001+0000", "event_type": "alert", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "flow_id": 5, "alert": {"signature_id": 9000001, "severity": 1, "action": "allowed"}}, "ids_alert"),
    "zeek": ({"_path": "dns", "ts": 1799000000.5, "uid": "C1", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.53", "query": "a.test"}, "dns"),
    "wazuh": ({"timestamp": "2027-01-10T10:00:00.000+0000", "id": "w1", "rule": {"id": "5710", "level": 5, "groups": ["authentication_failed", "authentication_fail"], "mitre": {"id": ["T1110"]}}, "agent": {"name": "h2"}}, "authentication"),
    "syslog": ("<38>Jan 10 10:00:00 gw sshd[11]: Failed password for invalid user bob from 192.0.2.5 port 22 ssh2", "authentication"),
}


@pytest.mark.parametrize("fmt", sorted(SAMPLES))
async def test_formats_normalize(fmt):
    rec, category = SAMPLES[fmt]
    out, _ = normalize(fmt, rec, NOW)
    assert out["category"] == category and out["event_time"] > 1_000_000_000
    if fmt == "wazuh":
        assert out["techniques"] == ["T1110"] and out["outcome"] == "failure"
    if fmt == "syslog":
        assert out["user_name"] == "bob" and out["src_ip"] == "192.0.2.5" and out["outcome"] == "failure"
    if fmt == "suricata_eve":
        assert out["rule_ref"] == "9000001" and out["severity"] == "high"


@pytest.mark.parametrize("fmt,rec", [("generic", {"category": "dns"}), ("generic", {"timestamp": NOW, "category": "nonsense"}), ("generic", {"timestamp": NOW + 200000, "category": "dns"}), ("generic", []),
                                     ("generic", {"timestamp": "yesterday", "category": "dns"}), ("suricata_eve", {"a": 1}), ("wazuh", {"rule": {}}), ("syslog", "hello"), ("zeek", {"x": 1}), ("ecs", {"event": 5})])
async def test_bad_records_are_rejected_not_guessed(fmt, rec):
    with pytest.raises(Rejected):
        normalize(fmt, rec, NOW)


async def test_redaction_by_name_pattern_and_source_field():
    clean, n = redact({"password": "hunter2", "a": {"api_key": "k", "msg": "login password=hunter2 url https://bob:pw@x.test/ Authorization: Bearer abcdefghijklmnop"}, "ssn": "1", "ok": "fine"}, ["ssn"])
    text = json.dumps(clean)
    assert "hunter2" not in text and "abcdefghijklmnop" not in text and ":pw@" not in text and clean["ssn"] == MASK and clean["ok"] == "fine" and n >= 5


async def test_ingest_dedup_order_assets_redaction_and_hash(svc, db, clock):
    await db.execute("INSERT INTO ic_assets (asset_id,workspace_id,asset_type,canonical_key,display_name,first_seen,last_seen,created_at,updated_at) VALUES ('a1','w1','host','web01','web01',1,1,1,1)")
    await db.execute("INSERT INTO ic_asset_identifiers VALUES ('i1','a1','w1','hostname','web01')")
    src = await svc.create_source("w1", ADMIN, "s1", "generic")
    row = await svc.authenticate(src["source_id"], src["token"])
    batch = [ev(2, clock(), timestamp=clock() - 5), ev(1, clock(), timestamp=clock() - 500, password="hunter2", extra_unknown={"kept": 1}), ev(2, clock())]
    r = await svc.ingest(row, batch)
    assert (r["accepted"], r["duplicates"], r["rejected"]) == (2, 1, 0)
    assert (await svc.ingest(row, batch))["duplicates"] == 3, "replay stores nothing"
    found = await svc.search("w1", {"host": "web01"})
    assert [e["source_event_id"] for e in found["items"]] == ["e2", "e1"] and found["items"][0]["asset_id"] == "a1" and found["items"][0]["outcome"] == "failure"
    detail = await svc.get_event("w1", found["items"][1]["event_id"])
    assert detail["original"]["extra_unknown"] == {"kept": 1} and detail["original"]["password"] == MASK and len(detail["source_reference"]["original_sha256"]) == 64
    assert (await svc.search("w1", {"q": "hunter2"}))["total"] == 0 and (await svc.search("w2", {}))["total"] == 0
    with pytest.raises(IntelligenceError) as e:
        await svc.get_event("w2", detail["event_id"])
    assert e.value.status_code == 404


async def test_source_authentication_rotation_and_disable(svc):
    src = await svc.create_source("w1", ADMIN, "s1", "generic")
    assert "token" in src and "token_hash" not in json.dumps(src) and "token" not in await svc.get_source("w1", src["source_id"])
    for sid, token in ((src["source_id"], "wrong"), ("nope", src["token"])):
        with pytest.raises(IntelligenceError) as e:
            await svc.authenticate(sid, token)
        assert e.value.status_code == 401
    new = await svc.rotate_token("w1", src["source_id"])
    with pytest.raises(IntelligenceError):
        await svc.authenticate(src["source_id"], src["token"])
    await svc.authenticate(src["source_id"], new["token"])
    await svc.set_enabled("w1", src["source_id"], False)
    with pytest.raises(IntelligenceError):
        await svc.authenticate(src["source_id"], new["token"])


async def test_backpressure(svc, clock):
    src = await svc.create_source("w1", ADMIN, "s1", "generic", rate_per_min=3)
    row = await svc.source_row("w1", src["source_id"])
    await svc.ingest(row, [ev(1, clock()), ev(2, clock())])
    with pytest.raises(IntelligenceError) as e:
        await svc.ingest(row, [ev(3, clock()), ev(4, clock())])
    assert e.value.status_code == 429
    await svc.ingest(row, [ev(3, clock())])
    clock.advance(61)
    await svc.ingest(row, [ev(4, clock()), ev(5, clock())])
    with pytest.raises(IntelligenceError) as e:
        await svc.ingest(row, [ev(1, clock())] * 1001)
    assert e.value.status_code == 413


async def test_dead_letters_retry_is_bounded(svc, clock):
    src = await svc.create_source("w1", ADMIN, "s1", "generic")
    row = await svc.source_row("w1", src["source_id"])
    r = await svc.ingest(row, [{"category": "dns", "token": "abc123secret"}, ev(1, clock()), {"huge": "x" * 70000}])
    assert r["accepted"] == 1 and r["rejected"] == 2
    items = (await svc.dead_letters("w1"))["items"]
    assert "abc123secret" not in json.dumps(items)
    dl = next(i for i in items if "timestamp" in i["reason"])
    for _ in range(MAX_ATTEMPTS):
        last = await svc.retry_dead_letter("w1", dl["dl_id"])
    assert last["status"] == "exhausted" and (await svc.dead_letters("w1"))["total"] == 1, "retries never create more dead letters"
    with pytest.raises(IntelligenceError):
        await svc.retry_dead_letter("w1", dl["dl_id"])
    other = (await svc.dead_letters("w1"))["items"][0]
    assert (await svc.discard_dead_letter("w1", other["dl_id"]))["status"] == "discarded"


async def test_retention(svc, clock):
    src = await svc.create_source("w1", ADMIN, "s1", "generic", retention_days=1)
    row = await svc.source_row("w1", src["source_id"])
    await svc.ingest(row, [ev(1, clock()), {"bad": 1}])
    assert (await svc.purge_expired())["events_deleted"] == 0
    clock.advance(2 * 86400)
    assert await svc.purge_expired("w1") == {"events_deleted": 1, "dead_letters_deleted": 1}


async def test_control_registry(controls, svc, clock, db):
    body = {"name": "siem1", "category": "siem", "vendor": "OpenSearch", "product": "OpenSearch"}
    c = await controls.create("w1", ADMIN, body)
    assert c["integration_status"] == "not_integrated" and c["health_status"] == "unknown" and "does not demonstrate" in c["note"]
    for bad in ({**body, "category": "magic", "name": "x"}, {"name": "y"}, {**body, "name": "z", "health_status": "healthy"}):
        with pytest.raises(IntelligenceError):
            await controls.create("w1", ADMIN, bad)
    with pytest.raises(IntelligenceError) as e:
        await controls.set_assets("w1", ADMIN, c["control_id"], ["nope"], [])
    assert e.value.status_code == 404
    src = await svc.create_source("w1", ADMIN, "s1", "generic", control_id=c["control_id"])
    await svc.ingest(await svc.source_row("w1", src["source_id"]), [ev(1, clock())])
    got = await controls.get("w1", c["control_id"])
    assert got["integration_status"] == "receiving" and got["last_sync_at"]
    with pytest.raises(IntelligenceError) as e:
        await controls.update("w1", ADMIN, c["control_id"], {"product_version": "2"}, row_version=99)
    assert e.value.status_code == 409
    with pytest.raises(IntelligenceError):
        await controls.get("w2", c["control_id"])
    with pytest.raises(IntelligenceError):
        await svc.create_source("w2", ADMIN, "s2", "generic", control_id=c["control_id"])
