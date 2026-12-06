"""Windows x64 bind/exec from blob paths only (no embedded payload bytes)."""

import os
import struct
import tempfile
import unittest
from unittest import mock

import socket

from siorf.binary_analysis.shellcode.shellcode_errors import ShellcodeCapabilityUnavailable
from siorf.binary_analysis.shellcode.windows_x64_payloads import (
    WIN_X64_BIND_SINGLE_SIZE,
    build_win_x64_bind_tcp,
    build_win_x64_winexec,
    patch_bind_tcp_port,
)


def _sock_qword(port: int) -> int:
    hp = socket.htons(int(port))
    raw8 = bytes((2, 0, hp & 0xFF, (hp >> 8) & 0xFF, 0, 0, 0, 0))
    return struct.unpack("<Q", raw8)[0]


def synthetic_bind_505() -> bytes:
    buf = bytearray(b"\x90" * WIN_X64_BIND_SINGLE_SIZE)
    buf[232:234] = b"\x49\xBC"
    struct.pack_into("<Q", buf, 234, _sock_qword(4444))
    return bytes(buf)


class TestWindowsX64Payloads(unittest.TestCase):
    def test_bind_missing_blob_raises_capability(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch(
                "siorf.binary_analysis.shellcode.windows_x64_payloads._BLOB_BIND"
            ) as p:
                p.is_file.return_value = False
                with self.assertRaises(ShellcodeCapabilityUnavailable) as ctx:
                    build_win_x64_bind_tcp(4444)
                self.assertIn("bind_tcp", str(ctx.exception))

    def test_bind_port_patch_roundtrip(self):
        blob = synthetic_bind_505()
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(blob)
            path = f.name
        try:
            with mock.patch.dict(os.environ, {"SIORF_WIN_BIND_BLOB_PATH": path}, clear=False):
                raw4444 = build_win_x64_bind_tcp(4444)
                raw9000 = build_win_x64_bind_tcp(9000)
            self.assertEqual(raw4444, blob)
            self.assertEqual(len(raw9000), WIN_X64_BIND_SINGLE_SIZE)
            self.assertNotEqual(raw9000, blob)
            self.assertNotEqual(raw4444[232:240], raw9000[232:240])
        finally:
            os.unlink(path)

    def test_bind_patch_requires_mov_r12(self):
        with self.assertRaises(RuntimeError):
            patch_bind_tcp_port(b"\x90" * 32, 5555)

    def test_bind_env_path_missing_raises(self):
        with mock.patch.dict(os.environ, {"SIORF_WIN_BIND_BLOB_PATH": r"C:\nope\__missing___.bin"}, clear=False):
            with self.assertRaises(FileNotFoundError) as exc:
                build_win_x64_bind_tcp(4444)
            self.assertIn("SIORF_WIN_BIND_BLOB_PATH", str(exc.exception))

    def test_bind_env_wrong_size_raises(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"\x00" * 10)
            path = f.name
        try:
            with mock.patch.dict(os.environ, {"SIORF_WIN_BIND_BLOB_PATH": path}, clear=False):
                with self.assertRaises(ValueError) as exc:
                    build_win_x64_bind_tcp(4444)
            self.assertIn("505", str(exc.exception))
        finally:
            os.unlink(path)

    def test_winexec_appends_command(self):
        prefix = b"\xCC" * 64
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(prefix)
            pfx_path = f.name
        try:
            with mock.patch.dict(
                os.environ,
                {"SIORF_WIN_EXEC_PREFIX_PATH": pfx_path},
                clear=False,
            ):
                sc = build_win_x64_winexec("calc.exe")
            self.assertTrue(sc.startswith(prefix))
            self.assertTrue(sc.endswith(b"calc.exe\x00"))
            self.assertEqual(len(sc), len(prefix) + len(b"calc.exe") + 1)
        finally:
            os.unlink(pfx_path)

    def test_winexec_rejects_empty(self):
        prefix = b"\xCC" * 64
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(prefix)
            pfx_path = f.name
        try:
            with mock.patch.dict(
                os.environ,
                {"SIORF_WIN_EXEC_PREFIX_PATH": pfx_path},
                clear=False,
            ):
                with self.assertRaises(ValueError):
                    build_win_x64_winexec("  ")
        finally:
            os.unlink(pfx_path)

    def test_exec_missing_raises_capability(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch(
                "siorf.binary_analysis.shellcode.windows_x64_payloads._BLOB_EXEC_PREFIX"
            ) as p:
                p.is_file.return_value = False
                with self.assertRaises(ShellcodeCapabilityUnavailable):
                    build_win_x64_winexec("x")

    def test_exec_prefix_with_nul_rejected(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"A\x00B" + b"\x90" * 40)
            path = f.name
        try:
            with mock.patch.dict(os.environ, {"SIORF_WIN_EXEC_PREFIX_PATH": path}, clear=False):
                with self.assertRaises(ValueError) as exc:
                    build_win_x64_winexec("a")
                self.assertIn("NUL", str(exc.exception))
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
