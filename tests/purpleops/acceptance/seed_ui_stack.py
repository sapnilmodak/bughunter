"""Seeds the throwaway UI database: two users (direct insert), then everything else through the real HTTP API with real logins."""
import asyncio
import json
import sys
import time
import uuid

import requests

sys.path.insert(0, "/w")
from siorf.api.auth.password import hash_password  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402

API, PW = "http://ei-api:8000/api/v1", "Ui-Test-Passw0rd!x9"


async def users():
    db = PostgreSQLDatabase("postgresql://postgres:t@ei-pg:5432/ui", min_pool_size=1, max_pool_size=2)
    await db.connect()
    now = time.time()
    for u, role in (("pxadmin", "admin"), ("pxsecond", "admin")):
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, hash_password(PW), role, 1, "{}", now, now))
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", ("ui-ws", "UI test workspace", "", "pxadmin", now))
    for u in ("pxadmin", "pxsecond"):
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?) ON CONFLICT DO NOTHING", ("ui-ws", u, "admin", now))
    await db.close()


def session(user):
    s = requests.Session()
    r = s.post(f"{API}/auth/login", json={"username": user, "password": PW}, timeout=30)
    assert r.status_code == 200, (r.status_code, r.text[:300])
    s.headers["Authorization"] = "Bearer " + r.json()["access_token"]
    return s


async def graph():
    """Synthetic Phase 2/3 data (identity import, assets, one finding) and an attack path analysis, so the attack graph screen has something real to overlay."""
    from siorf.reasoning.service import ReasoningService
    from tests.reasoning.conftest import seed
    db = PostgreSQLDatabase("postgresql://postgres:t@ei-pg:5432/ui", min_pool_size=1, max_pool_size=4)
    await db.connect()
    svc = ReasoningService(db)
    await svc.ensure_schema()
    await seed(svc, db, "ui-ws")
    r = await svc.analyze_attack_paths("ui-ws", {"type": "external"}, None, None, "pxadmin")
    print("attack paths", r["paths"])
    await db.close()


asyncio.run(users())
asyncio.run(graph())
a, b = session("pxadmin"), session("pxsecond")
Q = {"workspace_id": "ui-ws"}


def call(s, method, path, body=None, expect=(200, 201), **params):
    r = s.request(method, API + path, json=body, params={**Q, **params}, timeout=120)
    assert r.status_code in expect, f"{method} {path}: {r.status_code} {r.text[:500]}"
    return r.json()


P, C = "/purple-team", "/campaigns"
print("attack", call(a, "POST", "/attack-intelligence/sync", {"domain": "enterprise-attack", "version": "20.1"})["outcome"])
control = call(a, "POST", f"{P}/controls", {"name": "OpenSearch SIEM", "category": "siem", "vendor": "OpenSearch Project", "product": "OpenSearch"})["control_id"]
src = call(a, "POST", f"{P}/telemetry/sources", {"name": "siem-feed", "format": "generic", "control_id": control})
rule = call(a, "POST", f"{P}/rules", {"name": "Failed service logon", "format": "sigma", "content": "title: Failed service logon\nlogsource:\n  category: authentication\ndetection:\n  sel:\n    outcome: failure\n  condition: sel\ntags:\n  - attack.t1110\n"})["rule_id"]
assert call(a, "POST", f"{P}/rules/{rule}/validate", {})["valid"]
camp = call(a, "POST", C, {"name": "Detection validation Q4", "objectives": ["validate logon detection"], "expires_at": time.time() + 86400 * 7})["campaign_id"]
call(a, "POST", f"{C}/{camp}/members", {"user_id": "pxsecond", "op_role": "approver"})
call(a, "POST", f"{C}/{camp}/scope", {"add": [{"kind": "include", "target_type": "domain", "value": "example.com"}]})
call(a, "POST", f"{C}/{camp}/roe", {"rules": {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "forbidden_actions": ["denial_of_service"], "required_approvals": 1}})
req = call(a, "POST", f"{C}/{camp}/request-activation")
call(b, "POST", f"{C}/approvals/{req['approval_id']}/vote", {"decision": "approve"})
call(a, "POST", f"{C}/{camp}/activate")
definition = {"attack_techniques": ["T1110"], "non_destructive": True, "timeout_s": 600, "required_control_categories": ["siem"], "method": {"kind": "manual_action", "instructions": "Enter a wrong password once."},
              "expected": {"events": [{"id": "logon", "category": "authentication", "match": {"outcome": "failure"}}], "detections": [{"id": "alert", "external_rule_id": "R-100"}]}}
sc = call(a, "POST", f"{P}/validation-scenarios", {"key": "logon", "name": "Failed logon telemetry", "category": "authentication_telemetry", "objective": "logged and alerted", "definition": definition})["scenario_id"]
call(b, "POST", f"{P}/validation-scenarios/{sc}/decision", {"decision": "approve"})
call(a, "POST", f"{P}/campaigns", {"campaign_id": camp, "campaign_type": "detection_validation", "config": {"objective": "validate", "control_ids": [control]}})
v = call(a, "POST", f"{P}/validations", {"campaign_id": camp, "scenario_id": sc, "target": "example.com", "control_ids": [control], "context": {"host": "web01", "user_name": "svc_ui"}})["validation_id"]
call(a, "POST", f"{P}/validations/{v}/start", {})
time.sleep(1)
r = requests.post(f"{API}/purple-ingest/{src['source_id']}", json=[{"timestamp": time.time(), "category": "authentication", "outcome": "failure", "host": "web01", "user_name": "svc_ui", "event_type": "logon", "password": "must-not-appear"}], headers={"X-Ingest-Token": src["token"]}, timeout=30)
assert r.status_code == 200 and r.json()["accepted"] == 1, r.text
done = call(a, "POST", f"{P}/validations/{v}/evaluate", {"close_window": True})
assert done["detection_status"] == "NOT_DETECTED" and done["evidence_artifact_id"], done
call(a, "POST", f"{P}/threat-profiles", {"name": "APT29 reference", "group_ids": ["G0016"]})
call(a, "POST", f"{P}/coverage/snapshots", {})
call(a, "POST", f"{P}/reports", {"kind": "executive", "title": "Executive summary Q4", "campaign_id": camp})
s = call(a, "POST", f"{P}/schedules", {"name": "weekly logon", "campaign_id": camp, "scenario_id": sc, "target": "example.com", "frequency": "weekly", "control_ids": [control]})
print("seeded", json.dumps({"campaign": camp, "validation": v, "schedule": s["schedule_id"], "gaps": call(a, "GET", f"{P}/gaps")["total"]}))
