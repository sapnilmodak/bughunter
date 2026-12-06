"""Tests for the per-step execution REQUEST queue.

Verifies the governance guarantees, NOT any firing (the queue fires nothing):
review-only steps can't be requested, separation of duties holds, state
transitions are enforced, and the handoff never fires from here. Uses a real
in-memory sqlite via the project's Database (host-safe, no native libs).
"""

import asyncio
import unittest

from siorf.storage.database import Database
from siorf.unified_engagement.execution import (
    ExecutionRequestError,
    ExecutionRequestService,
    STATUS_EXECUTED,
    STATUS_REQUESTED,
)
from siorf.unified_engagement.normalizers import SRC_DAST, SRC_BINARY


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


ACTIVE_STEP = {"vulnerability": "command_injection", "type": "command",
               "endpoint": "http://localhost/run", "severity": "critical",
               "source_scan_type": SRC_DAST}
BINARY_STEP = {"vulnerability": "buffer_overflow", "endpoint": "binary://app#0x40",
               "severity": "high", "source_scan_type": SRC_BINARY}
REVIEW_STEP = {"vulnerability": "missing_security_header",
               "endpoint": "http://localhost/", "severity": "low",
               "source_scan_type": SRC_DAST}


async def _svc():
    db = Database(":memory:")
    await db.connect()
    return ExecutionRequestService(db)


class TestExecutionRequests(unittest.TestCase):
    def test_review_only_step_refused(self):
        async def go():
            svc = await _svc()
            with self.assertRaises(ExecutionRequestError) as ctx:
                await svc.create_request("eng1", REVIEW_STEP, requested_by="op1")
            self.assertEqual(ctx.exception.code, "not_executable")
        run(go())

    def test_create_active_step_is_non_firing(self):
        async def go():
            svc = await _svc()
            rec = await svc.create_request("eng1", ACTIVE_STEP, requested_by="op1")
            self.assertEqual(rec["status"], STATUS_REQUESTED)
            self.assertEqual(rec["requested_by"], "op1")
            self.assertEqual(rec["operation"], "web_active_exploit")
            self.assertFalse(rec["handoff"]["fires_from_here"])
            self.assertEqual(rec["handoff"]["fire_permission"], "poc:execute")
        run(go())

    def test_binary_step_gets_binary_handoff(self):
        async def go():
            svc = await _svc()
            rec = await svc.create_request("eng1", BINARY_STEP, requested_by="op1")
            self.assertEqual(rec["operation"], "binary_exploit")
            self.assertIn("binary-analysis", rec["handoff"]["fire_endpoint"])
        run(go())

    def test_cancel_forbidden_for_other_non_admin(self):
        async def go():
            svc = await _svc()
            rec = await svc.create_request("eng1", ACTIVE_STEP, requested_by="op1")
            with self.assertRaises(ExecutionRequestError) as ctx:
                await svc.cancel_request(rec["request_id"], actor="op2", is_admin=False)
            self.assertEqual(ctx.exception.code, "forbidden")
        run(go())

    def test_requester_can_cancel(self):
        async def go():
            svc = await _svc()
            rec = await svc.create_request("eng1", ACTIVE_STEP, requested_by="op1")
            out = await svc.cancel_request(rec["request_id"], actor="op1", is_admin=False)
            self.assertEqual(out["status"], "cancelled")
        run(go())

    def test_separation_of_duties_requester_cannot_execute(self):
        async def go():
            svc = await _svc()
            rec = await svc.create_request("eng1", ACTIVE_STEP, requested_by="admin_op")
            with self.assertRaises(ExecutionRequestError) as ctx:
                await svc.mark_executed(rec["request_id"], actor="admin_op")
            self.assertEqual(ctx.exception.code, "sod_violation")
        run(go())

    def test_different_admin_marks_executed_with_result(self):
        async def go():
            svc = await _svc()
            rec = await svc.create_request("eng1", ACTIVE_STEP, requested_by="op1")
            out = await svc.mark_executed(
                rec["request_id"], actor="admin1", result_ref={"verify_id": "v9"}
            )
            self.assertEqual(out["status"], STATUS_EXECUTED)
            self.assertEqual(out["result_ref"]["verify_id"], "v9")
            self.assertEqual(out["decided_by"], "admin1")
        run(go())

    def test_cannot_mark_executed_twice(self):
        async def go():
            svc = await _svc()
            rec = await svc.create_request("eng1", ACTIVE_STEP, requested_by="op1")
            await svc.mark_executed(rec["request_id"], actor="admin1")
            with self.assertRaises(ExecutionRequestError) as ctx:
                await svc.mark_executed(rec["request_id"], actor="admin2")
            self.assertEqual(ctx.exception.code, "bad_state")
        run(go())

    def test_list_filters_by_status(self):
        async def go():
            svc = await _svc()
            r1 = await svc.create_request("eng1", ACTIVE_STEP, requested_by="op1")
            await svc.create_request("eng1", BINARY_STEP, requested_by="op1")
            await svc.cancel_request(r1["request_id"], actor="op1")
            requested = await svc.list_requests(engagement_id="eng1", status=STATUS_REQUESTED)
            cancelled = await svc.list_requests(engagement_id="eng1", status="cancelled")
            self.assertEqual(len(requested), 1)
            self.assertEqual(len(cancelled), 1)
        run(go())


if __name__ == "__main__":
    unittest.main()
