"""shellcode_link: metadata-only bridge between the shellcode/binary-exploit
capability and generated scenarios. It annotates; it never generates."""

import unittest

from siorf.purple_team import shellcode_link as sl


class TestIsShellcodePhase(unittest.TestCase):
    def test_binary_exploit_dev_kind(self):
        self.assertTrue(sl.is_shellcode_phase({"execution_kind": "binary_exploit_dev"}))

    def test_shellcode_technique_id(self):
        self.assertTrue(sl.is_shellcode_phase({"mitre_technique_id": "T1055.001", "execution_kind": "manual"}))

    def test_other_phase_is_not(self):
        self.assertFalse(sl.is_shellcode_phase({"mitre_technique_id": "T1190", "execution_kind": "exposed_service"}))


class TestAnnotatePhase(unittest.TestCase):
    def test_annotates_shellcode_phase(self):
        p = sl.annotate_phase({"mitre_technique_id": "T1203", "execution_kind": "binary_exploit_dev"})
        self.assertTrue(p["uses_shellcode"])
        self.assertIn("confirmed", p["requires"].lower())
        self.assertIn("linux", p["shellcode_targets"])

    def test_noop_for_other_phase(self):
        p = sl.annotate_phase({"mitre_technique_id": "T1078.004", "execution_kind": "manual"})
        self.assertNotIn("uses_shellcode", p)


class TestCapabilities(unittest.TestCase):
    def test_capability_descriptor(self):
        cap = sl.shellcode_capabilities()
        self.assertIn("reverse_shell", cap["payload_types"])
        self.assertEqual(cap["targets"]["windows"], ["x64", "x86"])
        self.assertIn("T1055", cap["techniques"])


if __name__ == "__main__":
    unittest.main()
