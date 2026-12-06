"""Regressions: scope lists can be cleared, and discovery results stay with their own intake."""

import unittest

from fastapi import HTTPException

from siorf.api.auth.rbac import TenantScope
from siorf.api.routers.saas_intake import SaaSIntakeUpdate, update_intake
from siorf.api.routers.saas_intake_discovery import ApplyDiscoveryRequest, apply_discovery_job
from siorf.api.services.saas_intake_discovery_mapping import map_recon_to_intake_candidate
from siorf.api.services.saas_intake_service import SaaSIntakeService
from siorf.storage.database import Database

TEAM = TenantScope("team")

SCOPED = {
    "name": "Acme",
    "status": "active",
    "domains": ["app.example.com"],
    "notes": "old note",
    "testing_boundaries": {"in_scope": ["app.example.com"], "out_of_scope": ["admin.example.com"]},
    "approval_gates": {"written_authorization": True, "approvers": ["alice"]},
    "evidence_requirements": {"required_fields": ["endpoint"]},
}


class TestDiscoveryTargetDomain(unittest.TestCase):
    def _domains(self, target):
        return map_recon_to_intake_candidate(target, {})["fields"].get("domains", {}).get("suggested", [])

    def test_userinfo_never_makes_another_host_look_allowed(self) -> None:
        for target in ("http://allowed.com:x@evil.com/", "allowed.com:x@evil.com", "http://allowed.com\\@evil.com"):
            self.assertNotIn("allowed.com", self._domains(target), target)

    def test_ordinary_targets_still_map_to_their_host(self) -> None:
        for target in ("Example.com", "https://example.com:8443/a?b=1", "example.com:8080/path"):
            self.assertEqual(self._domains(target), ["example.com"], target)


class _Jobs:
    def __init__(self, intake_id):
        self.applied = False
        self.job = {
            "job_id": "j1", "intake_id": intake_id, "status": "completed", "source_type": "url_recon",
            "candidate": {"fields": {"domains": {"suggested": ["found.example.com"], "confidence": "high"}}},
        }

    async def get_job(self, _id, scope=None):
        return self.job

    async def mark_applied(self, _id, applied_by=None):
        self.applied = True


class TestSaaSIntakeScopeIntegrity(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.connect()
        self.svc = SaaSIntakeService(self.db)
        self.intake = await self.svc.create_profile(SCOPED, scope=TEAM)

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def _put(self, body):
        return await update_intake(self.intake["id"], SaaSIntakeUpdate(**body), self.svc, {"user_id": "u"}, TEAM)

    async def test_lists_and_notes_can_be_cleared(self) -> None:
        await self._put({
            "domains": [], "notes": "", "testing_boundaries": {"in_scope": [], "out_of_scope": []},
            "approval_gates": {"approvers": []}, "evidence_requirements": {"required_fields": []},
        })
        saved = await self.svc.get_profile(self.intake["id"])
        self.assertEqual(saved["domains"], [])
        self.assertEqual(saved["notes"], "")
        self.assertEqual(saved["testing_boundaries"]["in_scope"], [])
        self.assertEqual(saved["approval_gates"]["approvers"], [])
        self.assertEqual(saved["evidence_requirements"]["required_fields"], [])

    async def test_partial_update_keeps_everything_it_does_not_mention(self) -> None:
        saved = await self._put({"name": "Renamed"})
        self.assertEqual(saved["status"], "active")
        for key in ("domains", "notes", "testing_boundaries", "approval_gates", "evidence_requirements"):
            self.assertEqual(saved[key], self.intake[key], key)

    async def test_default_required_fields_when_not_supplied(self) -> None:
        created = await self.svc.create_profile({"name": "x"})
        self.assertIn("reproduction", created["evidence_requirements"]["required_fields"])

    async def _apply(self, jobs, intake_id):
        body = ApplyDiscoveryRequest(intake_id=intake_id, accepted_fields={"domains": True})
        return await apply_discovery_job("j1", body, jobs, self.svc, {"user_id": "u"}, TEAM)

    async def test_job_of_another_intake_is_rejected(self) -> None:
        other = await self.svc.create_profile({"name": "Other"}, scope=TEAM)
        jobs = _Jobs(self.intake["id"])
        with self.assertRaises(HTTPException) as caught:
            await self._apply(jobs, other["id"])
        self.assertEqual(caught.exception.status_code, 409)
        self.assertEqual((await self.svc.get_profile(other["id"]))["domains"], [])
        self.assertFalse(jobs.applied)

    async def test_job_applies_to_its_own_intake(self) -> None:
        out = await self._apply(_Jobs(self.intake["id"]), self.intake["id"])
        self.assertEqual(out["intake"]["domains"], ["app.example.com", "found.example.com"])
