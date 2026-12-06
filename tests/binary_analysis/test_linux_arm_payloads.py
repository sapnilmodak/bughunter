"""Capstone sanity checks for Linux ARM / AArch64 in-process shellcode."""

import unittest

import capstone as cs

from siorf.binary_analysis.shellcode.linux_arm_payloads import (
    build_linux_aarch64_bind_tcp,
    build_linux_aarch64_execve,
    build_linux_aarch64_reverse_tcp,
    build_linux_arm32_bind_tcp,
    build_linux_arm32_execve,
    build_linux_arm32_reverse_tcp,
)


class TestLinuxArmPayloads(unittest.TestCase):
    def test_aarch64_reverse_disassembles(self):
        raw = build_linux_aarch64_reverse_tcp("127.0.0.1", 4444)
        md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
        insns = list(md.disasm(raw, 0))
        self.assertGreater(len(insns), 5)
        self.assertEqual(insns[0].mnemonic, "mov")

    def test_aarch64_bind_non_empty(self):
        raw = build_linux_aarch64_bind_tcp(4444)
        self.assertGreater(len(raw), 32)

    def test_aarch64_execve(self):
        raw = build_linux_aarch64_execve("/bin/sh")
        self.assertGreater(len(raw), 20)
        md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN)
        self.assertGreater(len(list(md.disasm(raw, 0))), 4)

    def test_arm32_reverse_disassembles(self):
        raw = build_linux_arm32_reverse_tcp("127.0.0.1", 4444)
        md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
        insns = list(md.disasm(raw, 0))
        self.assertGreater(len(insns), 5)

    def test_arm32_bind(self):
        raw = build_linux_arm32_bind_tcp(4444)
        self.assertGreater(len(raw), 32)

    def test_arm32_execve(self):
        raw = build_linux_arm32_execve("/bin/sh")
        md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
        self.assertGreater(len(list(md.disasm(raw, 0))), 3)


if __name__ == "__main__":
    unittest.main()
