"""Dynamic SaaS threat model generation: MITRE selection, risk scoring, PASTA, versioning."""

import unittest

from siorf.api.services.saas_intake_service import SaaSIntakeService
from siorf.api.services.saas_threat_model_service import SaaSThreatModelService
from siorf.storage.database import Database


class SaaSThreatModelServiceTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.connect()
        self.intake_svc = SaaSIntakeService(self.db)
        self.model_svc = SaaSThreatModelService(self.db)

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def _make_intake(self, **overrides):
        payload = {"name": "Acme SaaS", "tenants": [{"name": "t1"}], "api_endpoints": ["/v1/users"]}
        payload.update(overrides)
        return await self.intake_svc.create_profile(payload)


class TestMitreTechniqueSelection(SaaSThreatModelServiceTestCase):
    async def test_threats_carry_ranked_mitre_techniques(self) -> None:
        intake = await self._make_intake(auth_methods={"oauth2": True})
        model = await self.model_svc.generate_from_intake(self.intake_svc, intake["id"])
        for threat in model["stride_threats"]:
            techniques = threat["mitre_techniques"]
            self.assertLessEqual(len(techniques), 5)
            scores = [item["selection_score"] for item in techniques]
            self.assertEqual(scores, sorted(scores, reverse=True))

    async def test_technique_selection_varies_with_tech_stack(self) -> None:
        cloud_intake = await self._make_intake(
            name="Cloud stack",
            tech_stack={"cloud_providers": ["aws"], "deployment_models": ["kubernetes"]},
            auth_methods={"oauth2": True},
        )
        bare_intake = await self._make_intake(name="Bare stack")
        cloud_model = await self.model_svc.generate_from_intake(self.intake_svc, cloud_intake["id"])
        bare_model = await self.model_svc.generate_from_intake(self.intake_svc, bare_intake["id"])
        cloud_ids = {t["technique_id"] for t in cloud_model["mitre_mappings"]}
        bare_ids = {t["technique_id"] for t in bare_model["mitre_mappings"]}
        self.assertNotEqual(cloud_ids, bare_ids)


class TestDfdTechStackExtension(SaaSThreatModelServiceTestCase):
    async def test_dfd_grows_with_declared_tech_stack_components(self) -> None:
        baseline_intake = await self._make_intake(name="Baseline")
        baseline_model = await self.model_svc.generate_from_intake(self.intake_svc, baseline_intake["id"])
        baseline_count = len(baseline_model["dfd"]["nodes"])

        extended_intake = await self._make_intake(
            name="Extended",
            tech_stack={"messaging": ["kafka"], "storage": ["s3"], "ci_cd_tools": ["github_actions"]},
        )
        extended_model = await self.model_svc.generate_from_intake(self.intake_svc, extended_intake["id"])
        extended_count = len(extended_model["dfd"]["nodes"])

        self.assertEqual(extended_count, baseline_count + 3)
        kinds = {node["kind"] for node in extended_model["dfd"]["nodes"]}
        self.assertIn("message_queue", kinds)
        self.assertIn("object_storage", kinds)
        self.assertIn("ci_cd_pipeline", kinds)


class TestDynamicRiskScoring(SaaSThreatModelServiceTestCase):
    async def test_risk_score_reflects_mfa_and_data_classification(self) -> None:
        high_risk_intake = await self._make_intake(
            name="High risk",
            auth_methods={"mfa": False},
            data_assets=[{"name": "pii", "classification": "confidential"}],
        )
        low_risk_intake = await self._make_intake(
            name="Low risk",
            tenants=[],
            auth_methods={"mfa": True},
            data_assets=[{"name": "marketing copy", "classification": "public"}],
        )
        high_model = await self.model_svc.generate_from_intake(self.intake_svc, high_risk_intake["id"])
        low_model = await self.model_svc.generate_from_intake(self.intake_svc, low_risk_intake["id"])

        def spoofing_risk(model):
            threat = next(t for t in model["stride_threats"] if t["stride"] == "Spoofing" and t["boundary"] == "auth boundary")
            return next(r for r in model["risk_register"] if r["linked_threat_id"] == threat["id"])

        high_risk = spoofing_risk(high_model)
        low_risk = spoofing_risk(low_model)

        self.assertGreater(high_risk["score"], low_risk["score"])
        self.assertIn("MFA is not declared", high_risk["rationale"])
        self.assertIn("sensitive data assets", high_risk["rationale"])
        self.assertNotIn("MFA is not declared", low_risk["rationale"])

    async def test_risk_scores_stay_within_bounds(self) -> None:
        intake = await self._make_intake(
            data_assets=[{"name": "pii", "classification": "restricted"}],
            auth_methods={"mfa": False},
        )
        model = await self.model_svc.generate_from_intake(self.intake_svc, intake["id"])
        for risk in model["risk_register"]:
            self.assertTrue(1 <= risk["likelihood"] <= 5)
            self.assertTrue(1 <= risk["impact"] <= 5)
            self.assertTrue(1 <= risk["score"] <= 25)
            self.assertIn(risk["severity"], {"low", "medium", "high", "critical"})


class TestDynamicPastaStages(SaaSThreatModelServiceTestCase):
    async def test_stage_three_decomposition_matches_actual_dfd_nodes(self) -> None:
        intake = await self._make_intake(tech_stack={"messaging": ["kafka"]})
        model = await self.model_svc.generate_from_intake(self.intake_svc, intake["id"])
        stage_three = next(s for s in model["pasta_stages"] if s["stage"] == 3)
        self.assertEqual(len(stage_three["output"]), len(model["dfd"]["nodes"]))

    async def test_stage_five_reflects_capability_tags(self) -> None:
        graphql_intake = await self._make_intake(tech_stack={"api_styles": ["GraphQL"]})
        graphql_model = await self.model_svc.generate_from_intake(self.intake_svc, graphql_intake["id"])
        stage_five = next(s for s in graphql_model["pasta_stages"] if s["stage"] == 5)
        self.assertTrue(any("GraphQL" in item for item in stage_five["output"]))

        bare_intake = await self._make_intake(name="Bare")
        bare_model = await self.model_svc.generate_from_intake(self.intake_svc, bare_intake["id"])
        bare_stage_five = next(s for s in bare_model["pasta_stages"] if s["stage"] == 5)
        self.assertFalse(any("GraphQL" in item for item in bare_stage_five["output"]))

    async def test_stage_six_traces_a_real_path_by_default(self) -> None:
        intake = await self._make_intake()
        model = await self.model_svc.generate_from_intake(self.intake_svc, intake["id"])
        stage_six = next(s for s in model["pasta_stages"] if s["stage"] == 6)
        self.assertTrue(stage_six["output"])
        self.assertNotEqual(stage_six["output"], ["No public-to-critical path inferred from current DFD"])

    async def test_find_attack_paths_returns_empty_for_disconnected_graph(self) -> None:
        dfd = {
            "nodes": [
                {"id": "a", "zone": "public", "criticality": "low"},
                {"id": "b", "zone": "internal", "criticality": "critical"},
            ],
            "edges": [],
        }
        paths = self.model_svc._find_attack_paths(dfd)
        self.assertEqual(paths, [])


class TestModelVersioning(SaaSThreatModelServiceTestCase):
    async def test_generate_from_intake_chains_versions(self) -> None:
        intake = await self._make_intake()
        first = await self.model_svc.generate_from_intake(self.intake_svc, intake["id"])
        second = await self.model_svc.generate_from_intake(self.intake_svc, intake["id"])
        self.assertEqual(first["version"], 1)
        self.assertIsNone(first["previous_model_id"])
        self.assertEqual(second["version"], 2)
        self.assertEqual(second["previous_model_id"], first["id"])

    async def test_get_history_orders_by_version_descending(self) -> None:
        intake = await self._make_intake()
        first = await self.model_svc.generate_from_intake(self.intake_svc, intake["id"])
        second = await self.model_svc.generate_from_intake(self.intake_svc, intake["id"])
        history = await self.model_svc.get_history(second["id"])
        self.assertEqual([m["id"] for m in history], [second["id"], first["id"]])

    async def test_generate_from_intake_missing_intake_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            await self.model_svc.generate_from_intake(self.intake_svc, "does-not-exist")


if __name__ == "__main__":
    unittest.main()
