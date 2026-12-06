"""Admin-gated shellcode generation endpoint: non-admins are refused and a
missing analysis 404s, before any generation. (Imports the FastAPI router, so
this runs in the API container, not on the App-Control-restricted host.)"""

import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException

from siorf.api.routers import purple_team as pt
from siorf.api.routers.purple_team import (
    ExploitGenerationRequest,
    admin_generate_shellcode,
    sync_attack_groups,
)


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


BODY = ExploitGenerationRequest(type="buffer_overflow", address=0, severity="high", description="x")


class TestAdminShellcodeGate(unittest.TestCase):
    def test_non_admin_refused_403(self):
        svc = AsyncMock()
        with self.assertRaises(HTTPException) as ctx:
            run(admin_generate_shellcode("a1", BODY, svc, {"user_id": "u", "role": "operator"}))
        self.assertEqual(ctx.exception.status_code, 403)
        svc.get_analysis.assert_not_called()  # refused before touching the analysis

    def test_missing_analysis_404(self):
        svc = AsyncMock()
        svc.get_analysis = AsyncMock(return_value=None)
        with self.assertRaises(HTTPException) as ctx:
            run(admin_generate_shellcode("a1", BODY, svc, {"user_id": "u", "role": "admin"}))
        self.assertEqual(ctx.exception.status_code, 404)


class TestSyncAttackGroupsGate(unittest.TestCase):
    def test_non_admin_refused_403(self):
        with self.assertRaises(HTTPException) as ctx:
            run(sync_attack_groups({"user_id": "u", "role": "operator"}))
        self.assertEqual(ctx.exception.status_code, 403)

    def test_admin_success(self):
        mgr = MagicMock()
        mgr.return_value.sync = AsyncMock(return_value={"status": "ok", "group_count": 174})
        with patch.object(pt, "GroupSyncManager", mgr):
            res = run(sync_attack_groups({"user_id": "u", "role": "admin"}))
        self.assertEqual(res["group_count"], 174)

    def test_admin_sync_failure_502(self):
        mgr = MagicMock()
        mgr.return_value.sync = AsyncMock(return_value={"status": "failed", "error": "network"})
        with patch.object(pt, "GroupSyncManager", mgr):
            with self.assertRaises(HTTPException) as ctx:
                run(sync_attack_groups({"user_id": "u", "role": "admin"}))
        self.assertEqual(ctx.exception.status_code, 502)


if __name__ == "__main__":
    unittest.main()
