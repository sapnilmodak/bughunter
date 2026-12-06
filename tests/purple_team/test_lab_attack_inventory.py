"""Read-only red-team lab inventory walk."""

import tempfile
import unittest
from pathlib import Path

from siorf.purple_team.lab_attack_inventory import build_red_team_lab_inventory


class TestLabAttackInventory(unittest.TestCase):
    def test_finds_py_and_respects_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a").mkdir()
            (root / "a" / "x.py").write_text("# x", encoding="utf-8")
            (root / "a" / "y.md").write_text("y", encoding="utf-8")
            (root / "b").mkdir()
            (root / "b" / "z.py").write_text("# z", encoding="utf-8")
            data = build_red_team_lab_inventory(root, max_depth=3, limit=1)
            self.assertTrue(data["truncated"])
            self.assertEqual(len(data["items"]), 1)

    def test_skips_pycache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pyc = root / "__pycache__"
            pyc.mkdir()
            (pyc / "a.py").write_text("print(1)", encoding="utf-8")
            (root / "ok.py").write_text("x", encoding="utf-8")
            data = build_red_team_lab_inventory(root, max_depth=2, limit=20)
            paths = {it["path"] for it in data["items"]}
            self.assertIn("ok.py", paths)
            self.assertTrue(all("__pycache__" not in p for p in paths))


if __name__ == "__main__":
    unittest.main()
