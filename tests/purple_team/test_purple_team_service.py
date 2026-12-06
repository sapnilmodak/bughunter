"""PurpleTeamService persistence (SQLite in-memory)."""

import tempfile
import time
import unittest

from siorf.api.auth.password import hash_password
from siorf.api.services.purple_team_service import PurpleTeamService
from siorf.storage.database import Database


class TestPurpleTeamService(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.connect()
        self.svc = PurpleTeamService(self.db)

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_seed_and_list_scenarios(self) -> None:
        await self.svc.seed_builtin_scenarios()
        items = await self.svc.list_scenarios()
        self.assertTrue(any("builtin-enterprise-impact-chain" in i["scenario_id"] for i in items))

    async def test_create_run_and_attach_analysis(self) -> None:
        await self.svc.seed_builtin_scenarios()
        run = await self.svc.create_run("builtin-supply-chain-software", title="Lab test")
        self.assertEqual(run["status"], "active")
        pid = run["scenario"]["phases"][0]["phase_id"]
        updated = await self.svc.update_phase(
            run["run_id"],
            pid,
            analysis_id="analysis-test-1",
            phase_status="in_progress",
        )
        st = next(p for p in updated["phases_state"] if p["phase_id"] == pid)
        self.assertEqual(st["analysis_id"], "analysis-test-1")

    async def test_append_exploit(self) -> None:
        await self.svc.seed_builtin_scenarios()
        run = await self.svc.create_run("builtin-supply-chain-software")
        pid = run["scenario"]["phases"][0]["phase_id"]
        await self.svc.update_phase(run["run_id"], pid, analysis_id="a1", phase_status="in_progress")
        u2 = await self.svc.append_exploit_to_phase(run["run_id"], pid, "exp-1")
        st = next(p for p in u2["phases_state"] if p["phase_id"] == pid)
        self.assertIn("exp-1", st["exploit_ids"])

    async def test_set_lab_root_requires_password(self) -> None:
        await self.svc._ensure_tables()
        now = time.time()
        await self.db.execute(
            """
            INSERT OR REPLACE INTO users
            (user_id, username, password_hash, role, active, metadata, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("u-lab", "labuser", hash_password("correct-horse"), "admin", 1, "{}", now, now),
        )
        with self.assertRaises(ValueError):
            await self.svc.set_red_team_lab_root("/tmp", "wrong-password", "u-lab")

        tmp = tempfile.gettempdir()
        st = await self.svc.set_red_team_lab_root(tmp, "correct-horse", "u-lab")
        self.assertTrue(st["configured"])
        self.assertTrue(st["path_exists"])


if __name__ == "__main__":
    unittest.main()
