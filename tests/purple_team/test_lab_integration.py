"""Stored lab path resolution (no execution)."""

import os
import tempfile
import unittest
from unittest.mock import patch

from siorf.purple_team.lab_integration import (
    flow_steps,
    get_flow_payload,
    resolve_effective_lab_status,
    resolve_stored_lab_root,
)


class TestLabIntegration(unittest.TestCase):
    def test_empty_stored(self) -> None:
        st = resolve_stored_lab_root("")
        self.assertFalse(st.configured)
        self.assertEqual(st.source, "database")

    def test_existing_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            st = resolve_stored_lab_root(tmp)
            self.assertTrue(st.configured)
            self.assertTrue(st.path_exists)

    def test_flow_steps_non_empty(self) -> None:
        self.assertGreaterEqual(len(flow_steps()), 4)

    def test_flow_payload_from_json(self) -> None:
        payload = get_flow_payload()
        self.assertIn("description", payload)
        self.assertIsInstance(payload["description"], str)
        self.assertTrue(payload["description"].strip())
        self.assertIsInstance(payload["flow_steps"], list)
        self.assertGreaterEqual(len(payload["flow_steps"]), 4)
        self.assertIsInstance(payload["siorf_flow_required"], bool)

    def test_effective_falls_back_to_env_when_db_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"SIORF_RED_TEAM_LAB_ROOT": tmp}, clear=False):
                st = resolve_effective_lab_status("")
                self.assertEqual(st.source, "environment")
                self.assertTrue(st.configured)
                self.assertTrue(st.path_exists)
                self.assertTrue(st.resolved_path)
                self.assertIn(os.path.normpath(tmp), os.path.normpath(st.resolved_path or ""))

    def test_effective_db_overrides_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp1:
            with tempfile.TemporaryDirectory() as tmp2:
                with patch.dict(
                    os.environ, {"SIORF_RED_TEAM_LAB_ROOT": tmp1}, clear=False
                ):
                    st = resolve_effective_lab_status(tmp2)
                    self.assertEqual(st.source, "database")
                    self.assertTrue(st.path_exists)


if __name__ == "__main__":
    unittest.main()
