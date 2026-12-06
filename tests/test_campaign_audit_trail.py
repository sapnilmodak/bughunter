import pytest

from siorf.campaigns import chain, schema
from siorf.campaigns.governance import GovernanceMixin
from siorf.intelligence.errors import IntelligenceError
from siorf.storage.database import Database


class CampaignAuditService(GovernanceMixin):
    def __init__(self, db):
        self.db = db

    async def ensure_schema(self):
        for statement in schema.DDL:
            await self.db.execute(statement)


@pytest.mark.asyncio
async def test_campaign_audit_pages_keep_integrity_checks_outside_the_filter():
    db = Database(":memory:")
    await db.connect()
    try:
        service = CampaignAuditService(db)
        await service.ensure_schema()
        await db.execute(
            "INSERT INTO cg_campaigns (campaign_id,workspace_id,name,objectives,status,expires_at,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            ("campaign", "workspace", "Assessment", "[]", "active", 10, "lead", 1, 1),
        )
        for index, (event_type, actor) in enumerate([
            ("campaign.created", "lead"), ("op.note", "operator"), ("op.note", "operator"),
        ], start=1):
            await chain.append(db, "cg_events", "campaign_id", "campaign", {
                "workspace_id": "workspace", "event_id": f"event-{index}",
                "event_type": event_type, "actor": actor, "occurred_at": float(index),
                "payload": "{}", "correlation_id": f"correlation-{index}",
            }, chain.EVENT_HASHED)

        first = await service.audit_trail("workspace", "campaign", actor="operator", limit=1)
        assert first["next_after_seq"] == 2
        assert first["integrity"]["checked"] == 3
        assert first["integrity"]["ok"]
        second = await service.audit_trail(
            "workspace", "campaign", after_seq=first["next_after_seq"], correlation_id="correlation-3",
        )
        assert [event["seq"] for event in second["events"]] == [3]
        assert second["next_after_seq"] is None
        assert second["integrity"] == first["integrity"]
        assert (await db.fetchone("SELECT status FROM cg_campaigns WHERE campaign_id=?", ("campaign",)))["status"] == "active"
        with pytest.raises(IntelligenceError) as error:
            await service.audit_trail("other-workspace", "campaign", limit=1)
        assert error.value.status_code == 404

        # The fixture leaves the append-only triggers off to simulate alteration.
        await db.execute("UPDATE cg_events SET actor=? WHERE campaign_id=? AND seq=?", ("changed", "campaign", 1))
        altered = await service.audit_trail("workspace", "campaign", actor="operator", limit=1)
        assert altered["integrity"]["first_bad_seq"] == 1
        assert not altered["integrity"]["ok"]
    finally:
        await db.close()
