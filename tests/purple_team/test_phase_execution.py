"""
Purple-team phase execution safety gates (SQLite in-memory).

Mirrors the gate-denial coverage in tests/test_poc_runner.py: kill switch off,
target not authorized, out of scope — execute_phase() must raise before any
engine is invoked, and start_phase_execution()/record_phase_execution_result()
must never leave a phase stuck in "running".
"""

import unittest
from unittest.mock import AsyncMock, patch

from siorf.api.services.purple_team_service import PurpleTeamService
from siorf.purple_team.phase_executors import (
    PhaseExecutionError,
    PhaseExecutionResult,
    authorize_target,
    execute_phase,
    get_executor,
)
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.storage.database import Database


class TestPhaseExecutorGates(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.connect()
        self.repo = AuthorizedTargetsRepository(self.db)

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_authorize_target_denies_when_kill_switch_off(self) -> None:
        with patch.dict("os.environ", {"PURPLE_TEAM_EXECUTION_ENABLED": "false"}, clear=False):
            with self.assertRaises(PhaseExecutionError) as ctx:
                await authorize_target("https://authorized.example", self.repo)
        self.assertEqual(ctx.exception.code, "execution_disabled")

    async def test_authorize_target_denies_unauthorized_target(self) -> None:
        with patch.dict("os.environ", {"PURPLE_TEAM_EXECUTION_ENABLED": "true"}, clear=False):
            with self.assertRaises(PhaseExecutionError) as ctx:
                await authorize_target("https://not-authorized.example", self.repo)
        self.assertEqual(ctx.exception.code, "target_not_authorized")

    async def test_authorize_target_falls_back_to_poc_execution_enabled(self) -> None:
        env = {"POC_EXECUTION_ENABLED": "true"}
        with patch.dict("os.environ", env, clear=True):
            await self.repo.add_target("authorized.example", "eng-1", "tester")
            row = await authorize_target("https://authorized.example", self.repo)
        self.assertEqual(row["target"], "authorized.example")

    async def test_execute_phase_denies_before_invoking_engine(self) -> None:
        """A denied gate must short-circuit before any executor function runs."""
        with patch.dict("os.environ", {"PURPLE_TEAM_EXECUTION_ENABLED": "false"}, clear=False):
            with patch(
                "siorf.purple_team.phase_executors._execute_recon", new_callable=AsyncMock
            ) as mock_recon:
                with self.assertRaises(PhaseExecutionError) as ctx:
                    await execute_phase(
                        "recon",
                        "https://authorized.example",
                        {"phase_id": "a1-recon"},
                        {"authorized_targets_repo": self.repo},
                    )
        self.assertEqual(ctx.exception.code, "execution_disabled")
        mock_recon.assert_not_called()

    async def test_execute_phase_unknown_kind_raises_no_executor(self) -> None:
        with self.assertRaises(PhaseExecutionError) as ctx:
            await execute_phase(
                "manual",
                "https://authorized.example",
                {"phase_id": "s1-build"},
                {"authorized_targets_repo": self.repo},
            )
        self.assertEqual(ctx.exception.code, "no_executor")

    async def test_get_executor_returns_none_for_manual(self) -> None:
        self.assertIsNone(get_executor("manual"))
        self.assertIsNone(get_executor("nonexistent_kind"))

    async def test_execute_phase_runs_authorized_recon(self) -> None:
        with patch.dict("os.environ", {"PURPLE_TEAM_EXECUTION_ENABLED": "true"}, clear=False):
            await self.repo.add_target("authorized.example", "eng-1", "tester")
            fake_result = PhaseExecutionResult(
                execution_kind="recon",
                target="authorized.example",
                success=True,
                summary="Recon complete: 0 subdomains, 0 open ports, 0 endpoints",
            )
            mock_recon = AsyncMock(return_value=fake_result)
            with patch.dict(
                "siorf.purple_team.phase_executors._EXECUTORS", {"recon": mock_recon}
            ):
                result = await execute_phase(
                    "recon",
                    "https://authorized.example",
                    {"phase_id": "a1-recon"},
                    {"authorized_targets_repo": self.repo},
                )
        mock_recon.assert_called_once()
        self.assertTrue(result.success)
        self.assertEqual(result.execution_kind, "recon")


class TestPurpleTeamServicePhaseExecutionLifecycle(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.connect()
        self.svc = PurpleTeamService(self.db)

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def _run_with_recon_phase(self):
        await self.svc.seed_builtin_scenarios()
        run = await self.svc.create_run("builtin-apt-style-campaign")
        pid = "a1-recon"
        return run, pid

    async def test_start_phase_execution_sets_running(self) -> None:
        run, pid = await self._run_with_recon_phase()
        updated = await self.svc.start_phase_execution(run["run_id"], pid, "authorized.example", "tester")
        st = next(p for p in updated["phases_state"] if p["phase_id"] == pid)
        self.assertEqual(st["execution_status"], "running")
        self.assertEqual(st["execution_target"], "authorized.example")

    async def test_start_phase_execution_rejects_double_start(self) -> None:
        run, pid = await self._run_with_recon_phase()
        await self.svc.start_phase_execution(run["run_id"], pid, "authorized.example", "tester")
        with self.assertRaises(ValueError):
            await self.svc.start_phase_execution(run["run_id"], pid, "authorized.example", "tester")

    async def test_record_phase_execution_result_success(self) -> None:
        run, pid = await self._run_with_recon_phase()
        await self.svc.start_phase_execution(run["run_id"], pid, "authorized.example", "tester")
        result = PhaseExecutionResult(
            execution_kind="recon",
            target="authorized.example",
            success=True,
            summary="ok",
            engine_output={"subdomains": []},
        )
        import time

        updated = await self.svc.record_phase_execution_result(
            run["run_id"], pid, "tester", time.time(), result=result
        )
        st = next(p for p in updated["phases_state"] if p["phase_id"] == pid)
        self.assertEqual(st["execution_status"], "succeeded")
        self.assertIsNotNone(st["execution_result_ref"])

        log = await self.svc.get_phase_execution_log(run["run_id"], pid)
        self.assertEqual(log["success"], True)
        self.assertEqual(log["target"], "authorized.example")

    async def test_record_phase_execution_result_denied_never_leaves_running(self) -> None:
        run, pid = await self._run_with_recon_phase()
        await self.svc.start_phase_execution(run["run_id"], pid, "not-authorized.example", "tester")
        import time

        updated = await self.svc.record_phase_execution_result(
            run["run_id"],
            pid,
            "tester",
            time.time(),
            result=None,
            error="target_not_authorized: not-authorized.example is not an authorized target",
        )
        st = next(p for p in updated["phases_state"] if p["phase_id"] == pid)
        self.assertNotEqual(st["execution_status"], "running")
        self.assertEqual(st["execution_status"], "denied")
        self.assertIn("target_not_authorized", st["last_error"])

    async def test_manual_workflow_unaffected_by_execution_fields(self) -> None:
        """PATCH .../phases/{id} (update_phase) must keep working exactly as before."""
        run, pid = await self._run_with_recon_phase()
        updated = await self.svc.update_phase(run["run_id"], pid, phase_status="completed", notes="done manually")
        st = next(p for p in updated["phases_state"] if p["phase_id"] == pid)
        self.assertEqual(st["status"], "completed")
        self.assertEqual(st["execution_status"], "not_started")


if __name__ == "__main__":
    unittest.main()
