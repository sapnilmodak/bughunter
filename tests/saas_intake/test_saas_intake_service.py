"""SaaSIntakeService persistence and tech-stack normalization (SQLite in-memory)."""

import unittest

from siorf.api.services.saas_intake_service import SaaSIntakeService
from siorf.storage.database import Database

TECH_STACK_FIELDS = (
    "languages",
    "frameworks",
    "cloud_providers",
    "deployment_models",
    "api_styles",
    "database_engines",
    "messaging",
    "storage",
    "ci_cd_tools",
)


class TestSaaSIntakeServiceTechStack(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.connect()
        self.svc = SaaSIntakeService(self.db)

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_create_profile_normalizes_and_aliases_tech_stack(self) -> None:
        profile = await self.svc.create_profile(
            {
                "name": "Acme",
                "tech_stack": {
                    "languages": ["Python", "TypeScript"],
                    "cloud_providers": ["Amazon Web Services"],
                    "deployment_models": ["K8s"],
                },
            }
        )
        stack = profile["tech_stack"]
        self.assertEqual(set(stack.keys()), set(TECH_STACK_FIELDS))
        self.assertEqual(stack["languages"], ["python", "typescript"])
        self.assertEqual(stack["cloud_providers"], ["aws"])
        self.assertEqual(stack["deployment_models"], ["kubernetes"])

    async def test_non_dict_tech_stack_input_normalizes_to_empty_lists(self) -> None:
        profile = await self.svc.create_profile({"name": "Acme", "tech_stack": "not-a-dict"})
        self.assertTrue(all(profile["tech_stack"][field] == [] for field in TECH_STACK_FIELDS))

    async def test_unknown_tech_stack_fields_are_dropped(self) -> None:
        profile = await self.svc.create_profile({"name": "Acme", "tech_stack": {"unknown_field": ["x"]}})
        self.assertNotIn("unknown_field", profile["tech_stack"])

    async def test_tech_stack_persists_through_update_and_get(self) -> None:
        created = await self.svc.create_profile({"name": "Acme"})
        await self.svc.update_profile(created["id"], {"tech_stack": {"languages": ["go"]}})
        fetched = await self.svc.get_profile(created["id"])
        self.assertEqual(fetched["tech_stack"]["languages"], ["go"])

    async def test_readiness_reflects_tech_stack_presence(self) -> None:
        empty = await self.svc.create_profile({"name": "Acme"})
        self.assertFalse(empty["readiness"]["checks"]["tech_stack"])
        self.assertIn("tech_stack", empty["readiness"]["missing_sections"])

        populated = await self.svc.create_profile({"name": "Acme", "tech_stack": {"languages": ["python"]}})
        self.assertTrue(populated["readiness"]["checks"]["tech_stack"])
        self.assertNotIn("tech_stack", populated["readiness"]["missing_sections"])


if __name__ == "__main__":
    unittest.main()
