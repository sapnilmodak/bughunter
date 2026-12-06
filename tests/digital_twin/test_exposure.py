import time

import pytest

from siorf.intelligence.errors import IntelligenceError
from siorf.purpleops.controls import ControlService
from tests.identity.fixtures import arn
from tests.reasoning.conftest import put_asset, put_finding


async def _put_observation(db, ws, asset_id, source_engine, observed_at, attrs=None):
    sr_id = f"sr-{source_engine}-{asset_id}"
    await db.execute(
        "INSERT INTO ic_source_records (source_record_id,workspace_id,source_engine,source_table,source_id,content_hash,first_ingested_at,last_ingested_at) "
        "VALUES (?,?,?,?,?,?,?,?)", (sr_id, ws, source_engine, "fake_table", asset_id, "hash-" + sr_id, observed_at, observed_at))
    await db.execute(
        "INSERT INTO ic_asset_observations (observation_id,asset_id,workspace_id,source_record_id,observed_at,attributes_hash,attributes) VALUES (?,?,?,?,?,?,?)",
        ("obs-" + sr_id, asset_id, ws, sr_id, observed_at, "ah-" + sr_id, "{}"))


@pytest.mark.asyncio
async def test_create_exposure_rejects_empty_evidence(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "Evidence scope", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-x1", "high", "high", [])
    with pytest.raises(IntelligenceError):
        await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-x1", "high", "high", [""])


@pytest.mark.asyncio
async def test_analyze_creates_vulnerable_asset_from_real_open_finding(plat, actor, db):
    await put_asset(db, "w1", "w1-v1", "server", "v1", "v1", crit="high")
    await put_finding(db, "w1", "w1-f1", "w1-v1", "RCE in app", 94, lifecycle="open", sev="critical")
    await put_asset(db, "w1", "w1-v2", "server", "v2", "v2", crit="low")
    await put_finding(db, "w1", "w1-f2", "w1-v2", "Closed old bug", 1, lifecycle="closed", sev="critical")
    await put_asset(db, "w1", "w1-v3", "server", "v3", "v3", crit="low")
    await put_finding(db, "w1", "w1-f3", "w1-v3", "Minor issue", 1, lifecycle="open", sev="low")

    t = await plat.registry.create_twin("w1", actor, "Vuln scope", None, "enterprise", {"asset_ids": ["w1-v1", "w1-v2", "w1-v3"]}, [])
    result = await plat.exposure.analyze("w1", actor, t["twin_id"])
    assert result["created"]["vulnerable_asset"] == 1   # only w1-v1's open critical finding qualifies

    listed = await plat.exposure.list_exposures("w1", t["twin_id"], category="vulnerable_asset")
    assert listed["total"] == 1
    item = listed["items"][0]
    assert item["affected_entity_id"] == "w1-v1"
    assert item["evidence_refs"] == ["ic_findings:w1-f1"]
    assert item["status"] == "open"


@pytest.mark.asyncio
async def test_analyze_creates_missing_control_only_once_table_bootstrapped(plat, actor, db):
    await put_asset(db, "w1", "w1-m1", "server", "m1", "m1", crit="high")
    t = await plat.registry.create_twin("w1", actor, "Control scope", None, "enterprise", {"asset_ids": ["w1-m1"]}, [])

    result = await plat.exposure.analyze("w1", actor, t["twin_id"])
    assert result["control_table_available"] is False
    assert result["created"]["missing_control"] == 0   # honestly skipped, not fabricated as 0 real findings

    await ControlService(db).ensure_schema()   # bootstrap px_controls/px_control_assets with no rows attached
    result2 = await plat.exposure.analyze("w1", actor, t["twin_id"])
    assert result2["control_table_available"] is True
    assert result2["created"]["missing_control"] == 1

    listed = await plat.exposure.list_exposures("w1", t["twin_id"], category="missing_control")
    assert listed["total"] == 1
    assert listed["items"][0]["affected_entity_id"] == "w1-m1"
    assert listed["items"][0]["evidence_refs"]


@pytest.mark.asyncio
async def test_analyze_skips_missing_control_once_control_attached(plat, actor, db):
    await put_asset(db, "w1", "w1-n1", "server", "n1", "n1", crit="high")
    t = await plat.registry.create_twin("w1", actor, "Covered scope", None, "enterprise", {"asset_ids": ["w1-n1"]}, [])
    cs = ControlService(db)
    control = await cs.create("w1", actor, {"name": "EDR", "category": "edr", "vendor": "x", "product": "y"})
    await cs.set_assets("w1", actor, control["control_id"], add=["w1-n1"], remove=[])

    result = await plat.exposure.analyze("w1", actor, t["twin_id"])
    assert result["created"]["missing_control"] == 0


@pytest.mark.asyncio
async def test_analyze_creates_stale_assessment_for_old_observation(plat, actor, db):
    await put_asset(db, "w1", "w1-s1", "server", "s1", "s1", crit="high")
    old = time.time() - (200 * 86400)
    await _put_observation(db, "w1", "w1-s1", "scanner_a", old)
    await put_asset(db, "w1", "w1-s2", "server", "s2", "s2", crit="high")
    await _put_observation(db, "w1", "w1-s2", "scanner_a", time.time())
    await put_asset(db, "w1", "w1-s3", "server", "s3", "s3", crit="high")   # no observation/finding at all

    t = await plat.registry.create_twin("w1", actor, "Stale scope", None, "enterprise", {"asset_ids": ["w1-s1", "w1-s2", "w1-s3"]}, [])
    result = await plat.exposure.analyze("w1", actor, t["twin_id"])
    assert result["created"]["stale_assessment"] == 1

    listed = await plat.exposure.list_exposures("w1", t["twin_id"], category="stale_assessment")
    assert listed["items"][0]["affected_entity_id"] == "w1-s1"


@pytest.mark.asyncio
async def test_analyze_wires_excessive_privilege_and_unnecessary_trust_from_real_identity_analysis(plat, actor, db):
    from tests.identity.fixtures import aws_doc

    conn = await plat.reasoning.create_connector("w1", "aws", "acct", "import", None, {}, None, "alice")
    await plat.reasoning.collect("w1", conn["connector_id"], aws_doc(), "alice")

    admin_role = await db.fetchone("SELECT asset_id FROM ic_assets WHERE workspace_id=? AND canonical_key=?", ("w1", arn("role", "Ec2AdminRole")))
    public_role = await db.fetchone("SELECT asset_id FROM ic_assets WHERE workspace_id=? AND canonical_key=?", ("w1", arn("role", "PublicRole")))
    assert admin_role and public_role

    t = await plat.registry.create_twin("w1", actor, "Identity scope", None, "enterprise",
                                        {"asset_ids": [admin_role["asset_id"], public_role["asset_id"]]}, [])
    result = await plat.exposure.analyze("w1", actor, t["twin_id"])
    assert result["created"]["excessive_privilege"] >= 1
    assert result["created"]["unnecessary_trust"] >= 1

    priv = await plat.exposure.list_exposures("w1", t["twin_id"], category="excessive_privilege")
    assert any(i["affected_entity_id"] == admin_role["asset_id"] for i in priv["items"])
    trust = await plat.exposure.list_exposures("w1", t["twin_id"], category="unnecessary_trust")
    assert any(i["affected_entity_id"] == public_role["asset_id"] for i in trust["items"])
    assert all(i["evidence_refs"] for i in priv["items"] + trust["items"])


@pytest.mark.asyncio
async def test_analyze_leaves_out_of_scope_identity_principals_alone(plat, actor, db):
    from tests.identity.fixtures import aws_doc

    conn = await plat.reasoning.create_connector("w1", "aws", "acct", "import", None, {}, None, "alice")
    await plat.reasoning.collect("w1", conn["connector_id"], aws_doc(), "alice")
    await put_asset(db, "w1", "w1-unrelated", "server", "unrelated", "unrelated")

    t = await plat.registry.create_twin("w1", actor, "Narrow scope", None, "enterprise", {"asset_ids": ["w1-unrelated"]}, [])
    result = await plat.exposure.analyze("w1", actor, t["twin_id"])
    assert result["created"]["excessive_privilege"] == 0
    assert result["created"]["unnecessary_trust"] == 0


@pytest.mark.asyncio
async def test_analyze_reports_skipped_categories_honestly(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "Skip scope", None, "enterprise", {}, [])
    result = await plat.exposure.analyze("w1", actor, t["twin_id"])
    for cat in ("public_service", "weak_segmentation", "missing_telemetry", "unverified_control", "critical_dependency", "configuration_drift"):
        assert cat in result["skipped_categories"]
        assert result["skipped_categories"][cat]


@pytest.mark.asyncio
async def test_list_exposures_filters_by_status(plat, actor, db):
    await put_asset(db, "w1", "w1-z1", "server", "z1", "z1")
    t = await plat.registry.create_twin("w1", actor, "Status scope", None, "enterprise", {}, [])
    exp = await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-z1", "high", "high", ["ic_findings:fake"])
    assert exp["status"] == "open"

    open_list = await plat.exposure.list_exposures("w1", t["twin_id"], status="open")
    resolved_list = await plat.exposure.list_exposures("w1", t["twin_id"], status="resolved")
    assert open_list["total"] == 1
    assert resolved_list["total"] == 0

    with pytest.raises(IntelligenceError):
        await plat.exposure.list_exposures("w1", t["twin_id"], status="not_a_status")
