"""Pure logic of the deep overflow-analysis flow (deep_flow.py): overflow
classification, result shaping, crash-dump building. No engine/sandbox needed."""

import unittest

from siorf.binary_analysis import deep_flow as df


class TestClassifyOverflow(unittest.TestCase):
    def test_stack_from_crash_kind(self):
        self.assertEqual(df.classify_overflow(crash_kind="stack_buffer_overflow"), "stack")
        self.assertEqual(df.classify_overflow(crash_kind="asan_stack_buffer_overflow"), "stack")

    def test_heap_from_crash_kind(self):
        self.assertEqual(df.classify_overflow(crash_kind="heap_corruption"), "heap")
        self.assertEqual(df.classify_overflow(crash_kind="asan_heap_buffer_overflow"), "heap")

    def test_from_cwe(self):
        self.assertEqual(df.classify_overflow(cwe="CWE-121"), "stack")
        self.assertEqual(df.classify_overflow(cwe="CWE-787"), "heap")
        self.assertEqual(df.classify_overflow(cwe="CWE-120"), "stack")

    def test_other(self):
        self.assertEqual(df.classify_overflow(cwe="CWE-369"), "other")
        self.assertEqual(df.classify_overflow(finding_type="arithmetic_fault"), "other")


STATIC = [
    {"type": "unsafe_input_api", "severity": "high", "confidence_tier": "confirmed",
     "description": "Uses gets()", "evidence": {"cwe": "CWE-242", "symbol": "gets"}},
    {"type": "unbounded_copy_api", "severity": "medium", "confidence_tier": "needs_review",
     "description": "Uses strcpy()", "evidence": {"cwe": "CWE-120", "symbol": "strcpy"}},
]
CRASH = [
    {"type": "reproducible_crash", "address": 0x401156, "severity": "high", "confidence_tier": "confirmed",
     "description": "Heap buffer overflow", "evidence": {
         "source": "sandbox_replay", "cwe": "CWE-122", "signal": "SIGABRT",
         "crash_kind": "asan_heap_buffer_overflow", "detail": "ASan: heap-buffer-overflow",
         "stack_hash": "abc123", "frames": [{"function": "vuln", "address": "0x401156", "location": "vuln.c:4"}]}},
]


class TestShapeDeepResult(unittest.TestCase):
    def setUp(self):
        self.r = df.shape_deep_result(input_kind="binary", static_findings=STATIC,
                                      crash_findings=CRASH, binary_name="vuln", sandbox_available=True)

    def test_summary_counts(self):
        s = self.r["summary"]
        self.assertEqual(s["total_findings"], 3)
        self.assertEqual(s["stack"], 2)   # gets CWE-242 + strcpy CWE-120
        self.assertEqual(s["heap"], 1)    # asan heap
        self.assertEqual(s["confirmed"], 1)

    def test_overflow_findings_only(self):
        self.assertEqual(len(self.r["overflow_findings"]), 3)

    def test_dump_built_for_confirmed_crash(self):
        self.assertEqual(len(self.r["dumps"]), 1)
        d = self.r["dumps"][0]
        self.assertEqual(d["overflow_class"], "heap")
        self.assertIn("backtrace:", d["text"])
        self.assertIn("vuln", d["text"])

    def test_no_crash_no_dump(self):
        r = df.shape_deep_result(input_kind="binary", static_findings=STATIC)
        self.assertEqual(r["dumps"], [])
        self.assertEqual(r["summary"]["confirmed"], 0)


class TestCompileSource(unittest.TestCase):
    def test_unsupported_language(self):
        out = df.compile_source("x", language="rust")
        self.assertFalse(out["ok"])
        self.assertIn("unsupported", out["stderr"])


class TestConfirmWithInput(unittest.TestCase):
    def test_known_input_confirms_stack_crash(self):
        import os
        import tempfile
        from unittest.mock import patch
        import siorf.binary_analysis.sandbox.runner as runner

        gdb = (
            "Program terminated with signal SIGABRT, Aborted.\n"
            "*** stack smashing detected ***\n"
            "#0  0x00007ffff in __pthread_kill ()\n"
            "#1  0x00007ffff in raise ()\n"
            "#2  0x00007ffff in abort ()\n"
            "#3  0x000055555 in main () at /out/stack_vuln.c:11\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            binp = os.path.join(tmp, "target")
            open(binp, "wb").write(b"\x7fELF")

            class FakeSession:
                def __init__(self, config=None):
                    self.cfg = {"work_root": tmp}
                def _host_path(self, p):
                    return str(p)
                def _replay(self, host_dir, name, mode):
                    return gdb

            with patch.object(runner, "SandboxFuzzSession", FakeSession):
                finding = df.confirm_with_input(binp, b"A" * 300, config={"work_root": tmp})

        self.assertIsNotNone(finding)
        self.assertEqual(finding["evidence"]["crash_kind"], "stack_buffer_overflow")
        self.assertEqual(finding["evidence"]["signal"], "SIGABRT")
        self.assertEqual(finding["confidence_tier"], "confirmed")


class TestExtract(unittest.TestCase):
    def test_prefers_first_nonempty_known_key(self):
        self.assertEqual(df._extract({"vulnerabilities": [{"a": 1}]}, ("vulnerabilities", "findings")), [{"a": 1}])
        self.assertEqual(df._extract({"findings": [{"b": 2}]}, ("vulnerabilities", "findings")), [{"b": 2}])
        self.assertEqual(df._extract({}, ("vulnerabilities", "findings")), [])


if __name__ == "__main__":
    unittest.main()
