import tempfile
import unittest
from pathlib import Path

from siorf.yaml_interpreter.rulepack_manager import RulePackManager


class TestRulePackManagerNucleiPublish(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        root = Path(self.tmpdir.name)
        self.repo_path = root / "fake_repo"
        self.repo_path.mkdir()
        self.manager = RulePackManager(config={
            "root_dir": str(root / "rulepacks"),
            "active_dir": str(root / "rulepacks" / "active"),
            "active_dir_nuclei": str(root / "rulepacks" / "active_nuclei"),
            "git_dir": str(root / "rulepacks" / "git"),
        })
        self.manager.active_dir.mkdir(parents=True, exist_ok=True)
        self.manager.active_dir_nuclei.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_siorf_schema_yaml_goes_to_active_dir(self):
        (self.repo_path / "siorf-rule.yaml").write_text(
            "test:\n  id: x\npayload:\n  generator: sqli-auto\ndetection:\n  metrics: [reflection]\n",
            encoding="utf-8",
        )

        copied, copied_nuclei = self.manager._publish_siorf_yaml(self.repo_path, "fake_repo")

        self.assertEqual(copied, 1)
        self.assertEqual(copied_nuclei, 0)
        self.assertTrue((self.manager.active_dir / "fake_repo" / "siorf-rule.yaml").exists())
        self.assertFalse((self.manager.active_dir_nuclei / "fake_repo" / "siorf-rule.yaml").exists())

    def test_nuclei_schema_yaml_goes_to_active_dir_nuclei(self):
        (self.repo_path / "nuclei-template.yaml").write_text(
            "id: exposed-panel\ninfo:\n  name: Exposed Panel\n  severity: medium\nhttp:\n  - method: GET\n"
            "    path: [\"{{BaseURL}}/admin\"]\n    matchers:\n      - type: status\n        status: [200]\n",
            encoding="utf-8",
        )

        copied, copied_nuclei = self.manager._publish_siorf_yaml(self.repo_path, "fake_repo")

        self.assertEqual(copied, 0)
        self.assertEqual(copied_nuclei, 1)
        self.assertFalse((self.manager.active_dir / "fake_repo" / "nuclei-template.yaml").exists())
        self.assertTrue((self.manager.active_dir_nuclei / "fake_repo" / "nuclei-template.yaml").exists())

    def test_unrelated_yaml_is_published_nowhere(self):
        (self.repo_path / "ci.yaml").write_text("name: CI\non: [push]\njobs:\n  build:\n    steps: []\n", encoding="utf-8")

        copied, copied_nuclei = self.manager._publish_siorf_yaml(self.repo_path, "fake_repo")

        self.assertEqual(copied, 0)
        self.assertEqual(copied_nuclei, 0)

    def test_mixed_repo_sorts_each_file_correctly(self):
        (self.repo_path / "siorf-rule.yaml").write_text(
            "test:\n  id: x\npayload:\n  generator: sqli-auto\ndetection:\n  metrics: [reflection]\n",
            encoding="utf-8",
        )
        (self.repo_path / "nuclei-template.yaml").write_text(
            "id: exposed-panel\ninfo:\n  name: Exposed Panel\nhttp:\n  - matchers: []\n",
            encoding="utf-8",
        )
        (self.repo_path / "readme.yaml").write_text("unrelated: true\n", encoding="utf-8")

        copied, copied_nuclei = self.manager._publish_siorf_yaml(self.repo_path, "fake_repo")

        self.assertEqual(copied, 1)
        self.assertEqual(copied_nuclei, 1)


if __name__ == "__main__":
    unittest.main()
