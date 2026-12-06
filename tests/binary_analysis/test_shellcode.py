"""
Tests for shellcode generation.
"""

import os
import struct
import tempfile
import unittest
import unittest.mock

import socket

from siorf.binary_analysis.shellcode.generator import ShellcodeGenerator
from siorf.binary_analysis.shellcode.encoder import ShellcodeEncoder
from siorf.binary_analysis.shellcode.templates import ShellcodeTemplates
from siorf.binary_analysis.shellcode.windows_x64_payloads import WIN_X64_BIND_SINGLE_SIZE


def _win_bind_sock_qword(port: int) -> int:
    hp = socket.htons(int(port))
    raw8 = bytes((2, 0, hp & 0xFF, (hp >> 8) & 0xFF, 0, 0, 0, 0))
    return struct.unpack("<Q", raw8)[0]


def _synthetic_win_bind_blob() -> bytes:
    buf = bytearray(b"\x90" * WIN_X64_BIND_SINGLE_SIZE)
    buf[232:234] = b"\x49\xBC"
    struct.pack_into("<Q", buf, 234, _win_bind_sock_qword(4444))
    return bytes(buf)


class TestShellcodeGenerator(unittest.TestCase):
    """Test shellcode generator."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.generator = ShellcodeGenerator()
    
    def test_reverse_shell_generation(self):
        """Test reverse shell generation."""
        shellcode = self.generator.generate_reverse_shell(
            host="127.0.0.1",
            port=4444,
            architecture="x64",
            platform="linux"
        )
        self.assertIsNotNone(shellcode)
        self.assertGreater(len(shellcode.bytes), 0)
    
    def test_bind_shell_generation(self):
        """Test bind shell generation."""
        shellcode = self.generator.generate_bind_shell(
            port=4444,
            architecture="x64",
            platform="linux"
        )
        self.assertIsNotNone(shellcode)
        self.assertGreater(len(shellcode.bytes), 0)
    
    def test_execve_generation(self):
        """Test execve generation."""
        shellcode = self.generator.generate_execve(
            command="/bin/sh",
            architecture="x64",
            platform="linux"
        )
        self.assertIsNotNone(shellcode)
        self.assertGreater(len(shellcode.bytes), 0)

    def test_windows_x64_bind_generation(self):
        bind = _synthetic_win_bind_blob()
        prefix = b"\xCC" * 64
        with tempfile.NamedTemporaryFile(delete=False) as bf, tempfile.NamedTemporaryFile(
            delete=False
        ) as pf:
            bf.write(bind)
            pf.write(prefix)
            bind_path, pfx_path = bf.name, pf.name
        try:
            env = {
                "SIORF_WIN_BIND_BLOB_PATH": bind_path,
                "SIORF_WIN_EXEC_PREFIX_PATH": pfx_path,
            }
            with unittest.mock.patch.dict(os.environ, env, clear=False):
                shellcode = self.generator.generate_bind_shell(
                    port=4444,
                    architecture="x64",
                    platform="windows",
                )
            self.assertEqual(len(shellcode.bytes), 505)
        finally:
            os.unlink(bind_path)
            os.unlink(pfx_path)

    def test_windows_x64_exec_generation(self):
        prefix = b"\xCC" * 64
        with tempfile.NamedTemporaryFile(delete=False) as pf:
            pf.write(prefix)
            pfx_path = pf.name
        try:
            with unittest.mock.patch.dict(
                os.environ,
                {"SIORF_WIN_EXEC_PREFIX_PATH": pfx_path},
                clear=False,
            ):
                shellcode = self.generator.generate_execve(
                    command="cmd.exe /c echo ok",
                    architecture="x64",
                    platform="windows",
                )
            self.assertGreater(len(shellcode.bytes), len(prefix))
        finally:
            os.unlink(pfx_path)


class TestShellcodeEncoder(unittest.TestCase):
    """Test shellcode encoder."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.encoder = ShellcodeEncoder()
    
    def test_encoder_initialization(self):
        """Test encoder initialization."""
        self.assertIsNotNone(self.encoder)


class TestShellcodeTemplates(unittest.TestCase):
    """Test shellcode templates."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.templates = ShellcodeTemplates()
    
    def test_templates_initialization(self):
        """Test templates initialization."""
        self.assertIsNotNone(self.templates)

    def test_template_bytes_are_real_previews(self):
        """Representative template bytes should not be all-NOP placeholders."""
        for template in self.templates.list_templates():
            self.assertGreater(len(template.template_bytes), 0)
            self.assertNotEqual(
                template.template_bytes,
                b"\x90" * len(template.template_bytes),
                msg=f"{template.name} still uses placeholder NOP bytes",
            )

    def test_linux_preview_contains_parameter_bytes(self):
        """Concrete previews should embed the (non-routable) placeholder bytes.

        The preview host is the RFC 5737 TEST-NET-1 placeholder 192.0.2.1
        (= b"\\xc0\\x00\\x02\\x01"), not loopback, so the preview cannot be
        mistaken for a live loopback callback default. Port 4444 = b"\\x11\\x5c".
        """
        template = self.templates.get_template("linux_x64_reverse_shell")
        self.assertIsNotNone(template)
        self.assertIn(b"\xc0\x00\x02\x01", template.template_bytes)
        self.assertNotIn(b"\x7f\x00\x00\x01", template.template_bytes)
        self.assertIn(b"\x11\x5c", template.template_bytes)


class TestShellcodeValidation(unittest.TestCase):
    """Input validation for concrete shellcode generation."""

    def setUp(self):
        self.generator = ShellcodeGenerator()

    def test_invalid_port_rejected(self):
        with self.assertRaises(ValueError):
            self.generator.generate_bind_shell(
                port=70000,
                architecture="x64",
                platform="linux",
            )

    def test_invalid_host_rejected(self):
        with self.assertRaises(ValueError):
            self.generator.generate_reverse_shell(
                host="not-an-ip",
                port=4444,
                architecture="x64",
                platform="linux",
            )


if __name__ == '__main__':
    unittest.main()

