"""jadx decompile helpers: source scan + availability. The real jadx run is an
integration path (needs a real APK + minutes); here we test the pure scanner."""

import os
import tempfile
import unittest

from siorf.binary_analysis.parsers.apk_decompile import jadx_available, _scan_sources

GOOGLE_KEY = "AIza01234567890123456789012345678901234"


class TestDecompileScan(unittest.TestCase):
    def test_scan_recovered_java(self):
        root = tempfile.mkdtemp(prefix="jadxtest-")
        try:
            pkg = os.path.join(root, "com", "app")
            os.makedirs(pkg)
            with open(os.path.join(pkg, "Api.java"), "w", encoding="utf-8") as fh:
                fh.write('class Api { String key = "%s"; String url = "https://api.papa.test/v1/login"; }' % GOOGLE_KEY)
            with open(os.path.join(pkg, "Util.java"), "w", encoding="utf-8") as fh:
                fh.write("class Util { void f() {} }")
            out = _scan_sources(root)
            self.assertEqual(out["java_file_count"], 2)
            kinds = {s["kind"] for s in out["secrets"]}
            self.assertIn("google_api_key", kinds)
            self.assertTrue(any("api.papa.test" in u for u in out["endpoints"]))
            for s in out["secrets"]:
                self.assertNotIn(GOOGLE_KEY, s["redacted"])  # redacted
        finally:
            import shutil
            shutil.rmtree(root, ignore_errors=True)

    def test_availability_shape(self):
        a = jadx_available()
        self.assertIn("available", a)
        if not a["available"]:
            self.assertIn("reason", a)


if __name__ == "__main__":
    unittest.main()
