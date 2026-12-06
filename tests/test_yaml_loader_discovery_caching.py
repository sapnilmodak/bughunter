import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

from siorf.yaml_interpreter.loader import TestLoader


@contextmanager
def _count_rglob_calls():
    """Count real Path.rglob invocations without breaking its bound-method
    signature (patch.object(Path, "rglob", wraps=Path.rglob) fails because
    the wrapped unbound function then gets called without `self`)."""
    original_rglob = Path.rglob
    counter = {"n": 0}

    def counting_rglob(self, *args, **kwargs):
        counter["n"] += 1
        return original_rglob(self, *args, **kwargs)

    Path.rglob = counting_rglob
    try:
        yield counter
    finally:
        Path.rglob = original_rglob


def _write_test_yaml(directory: Path, filename: str, test_id: str, category: str, family: str = "xss") -> Path:
    path = directory / filename
    path.write_text(
        f"""
test:
  id: "{test_id}"
  name: "{test_id}"
  description: "Fixture test for loader caching tests."
  family: "{family}"
  priority: "P1"
target:
  endpoint: "*"
  method: ["GET"]
payload:
  generator: "custom"
detection:
  method: "signature"
reporting:
  category: "{category}"
""".strip(),
        encoding="utf-8",
    )
    return path


class TestYamlLoaderDiscoveryCaching(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.rules_dir = Path(self._tmpdir.name)
        _write_test_yaml(self.rules_dir, "a.yaml", "test-a", "injection")
        _write_test_yaml(self.rules_dir, "b.yaml", "test-b", "injection")
        _write_test_yaml(self.rules_dir, "c.yaml", "test-c", "misconfig")
        self.loader = TestLoader(tests_dir=str(self.rules_dir))

    def test_discover_only_scans_filesystem_once_across_repeated_calls(self):
        """Regression test: discover() re-ran a full filesystem rglob on
        every call. filter_by_family/filter_by_priority/get_test_by_id/
        get_statistics each called discover() at least once per invocation,
        so repeated calls re-walked the entire ruleset from disk every
        time. With caching, only the first discover() call for a given
        pattern should touch the filesystem."""
        with _count_rglob_calls() as counter:
            self.loader.discover()
            self.loader.discover()
            self.loader.discover()

        # rglob is called once per configured tests_dir per discover() call
        # pre-fix; with caching it should only happen for the first call.
        assert counter["n"] == 1

    def test_refresh_discovery_forces_a_rescan(self):
        with _count_rglob_calls() as counter:
            self.loader.discover()
            self.loader.refresh_discovery()
            self.loader.discover()

        assert counter["n"] == 2

    def test_different_patterns_are_cached_independently(self):
        with _count_rglob_calls() as counter:
            self.loader.discover("*.yaml")
            self.loader.discover("*.yml")
            self.loader.discover("*.yaml")  # should hit cache

        assert counter["n"] == 2

    def test_filter_by_category_does_not_rescan_per_test_id(self):
        """Regression test: filter_by_category called self.discover() (a
        full filesystem walk) once for EVERY test_id already known to be in
        that category, and even after finding a match it kept re-loading
        every remaining file too — an O(ids x files) filesystem scan
        instead of a single O(files) pass."""
        # Prime the index the way load_all/discover+load normally would.
        for path in self.loader.discover():
            self.loader.load(path)

        with _count_rglob_calls() as counter:
            results = self.loader.filter_by_category("injection")

        ids = {r["test"]["id"] for r in results}
        assert ids == {"test-a", "test-b"}
        # discover() should be served from cache here (already primed above).
        assert counter["n"] == 0

    def test_filter_by_family_returns_correct_tests(self):
        for path in self.loader.discover():
            self.loader.load(path)
        results = self.loader.filter_by_family("xss")
        assert len(results) == 3

    def test_get_test_by_id_returns_correct_test(self):
        for path in self.loader.discover():
            self.loader.load(path)
        result = self.loader.get_test_by_id("test-b")
        assert result is not None
        assert result["reporting"]["category"] == "injection"


if __name__ == "__main__":
    unittest.main()
