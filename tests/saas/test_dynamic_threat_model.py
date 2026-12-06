import unittest

from siorf.api.services.saas_intake_service import SaaSIntakeService
from siorf.api.services.saas_threat_model_service import SaaSThreatModelService
from siorf.storage.database import Database
from siorf.threat_intel import extract_capability_tags, get_technique_catalog


class TestDynamicThreatModel(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.db = Database(":memory:")
        await self.db.connect()
        self.intakes = SaaSIntakeService(self.db)
        self.models = SaaSThreatModelService(self.db)

    async def asyncTearDown(self):
        await self.db.close()

    async def test_stack_drives_catalog_risk_paths_and_versions(self):
        intake = await self.intakes.create_profile({
            "name": "Cloud platform", "domains": ["app.example.test"], "api_endpoints": ["https://app.example.test/graphql"],
            "environments": [{"name": "production"}], "tenants": [{"name": "tenant-a"}],
            "data_assets": [{"name": "customer records", "classification": "restricted"}],
            "tenant_roles": [{"name": "admin"}], "auth_methods": {"oauth2": True, "mfa": False},
            "testing_boundaries": {"in_scope": ["app.example.test"]}, "rate_limits": {"max_requests_per_second": 1},
            "approval_gates": {"written_authorization": True, "manual_poc_required": True},
            "tech_stack": {"cloud_providers": ["aws"], "deployment_models": ["k8s"], "api_styles": ["graphql"], "database_engines": ["postgres"], "storage": ["s3"], "ci_cd_tools": ["github actions"]},
        })
        first = await self.models.generate_from_intake(self.intakes, intake["id"], user_id="u1")
        second = await self.models.generate_from_intake(self.intakes, intake["id"], user_id="u1")
        self.assertEqual(first["version"], 1)
        self.assertEqual(second["version"], 2)
        self.assertEqual(second["previous_model_id"], first["id"])
        self.assertTrue({"aws", "kubernetes", "graphql", "postgresql"}.issubset(set(first["generation_context"]["capability_tags"])))
        self.assertTrue(any(node["kind"] == "object_storage" for node in first["dfd"]["nodes"]))
        self.assertTrue(any(threat["mitre_techniques"] for threat in first["stride_threats"]))
        self.assertTrue(any(item["rationale"] for item in first["risk_register"]))
        self.assertNotIn("browser", first["pasta_stages"][2]["output"])
        self.assertEqual(len(await self.models.get_history(second["id"])), 2)

    def test_catalog_uses_real_capability_overlap(self):
        selected = get_technique_catalog().select({"graphql", "aws", "oauth2"}, stride_category="Spoofing")
        self.assertTrue(selected)
        self.assertTrue(any(item["matched_tags"] for item in selected))

