"""Metasploit adapter: login, console-driven module run and output capture,
graceful degrade - all against a mocked msfrpcd (no real Metasploit)."""

import asyncio
import unittest

import siorf.attack_engine.metasploit_adapter as mod
from siorf.attack_engine.metasploit_adapter import MsfConn, msf_run_module, msf_status


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class FakeMsf:
    """Simulates msfrpcd's msgpack RPC: login, console create/write/read, sessions."""
    def __init__(self):
        self.reads = 0
        self.written = []

    async def rpc(self, conn, method, *args):
        if method == "auth.login":
            return {"result": "success", "token": "tok-123"}
        if method == "auth.logout":
            return {"result": "success"}
        if method == "core.version":
            return {"version": "6.4.0", "ruby": "3.1", "api": "1.0"}
        if method == "console.create":
            return {"id": "7", "prompt": "msf6 >", "busy": False}
        if method == "console.write":
            self.written.append(args[-1])
            return {"wrote": len(args[-1])}
        if method == "console.read":
            self.reads += 1
            if self.reads == 1:
                return {"data": "[*] Running module against 127.0.0.1\n", "prompt": "msf6 >", "busy": True}
            return {"data": "[+] 127.0.0.1:445 - Host is likely VULNERABLE\n", "prompt": "msf6 >", "busy": False}
        if method == "session.list":
            return {}
        if method == "console.destroy":
            return {"result": "success"}
        raise AssertionError(f"unexpected rpc {method}")


class TestMsfAdapter(unittest.TestCase):
    def setUp(self):
        self.fake = FakeMsf()
        self._orig = mod._rpc
        mod._rpc = self.fake.rpc
        # make the read-loop sleep a no-op so the test is instant
        self._sleep = mod._async_sleep
        async def nosleep(_s):  # noqa: ANN001
            return None
        mod._async_sleep = nosleep

    def tearDown(self):
        mod._rpc = self._orig
        mod._async_sleep = self._sleep

    def test_status_ok(self):
        out = run(msf_status(MsfConn(host="127.0.0.1", password="x")))
        self.assertTrue(out["available"])
        self.assertEqual(out["version"], "6.4.0")

    def test_run_module_captures_output(self):
        out = run(msf_run_module(
            MsfConn(host="127.0.0.1", password="x"),
            "auxiliary", "scanner/smb/smb_ms17_010", {"THREADS": 4}, rhosts="127.0.0.1",
        ))
        self.assertTrue(out["ran"])
        self.assertEqual(out["module"], "auxiliary/scanner/smb/smb_ms17_010")
        self.assertIn("likely VULNERABLE", out["output"])
        # RHOSTS + the option were written into the console
        joined = "".join(self.fake.written)
        self.assertIn("use auxiliary/scanner/smb/smb_ms17_010", joined)
        self.assertIn("set RHOSTS 127.0.0.1", joined)
        self.assertIn("set THREADS 4", joined)

    def test_bad_module_type_refused(self):
        out = run(msf_run_module(MsfConn(host="127.0.0.1", password="x"),
                                 "../evil", "x", {}, rhosts="127.0.0.1"))
        self.assertFalse(out["ran"])


class TestMsfDegrade(unittest.TestCase):
    def test_unreachable_is_graceful(self):
        async def boom(conn, method, *args):
            raise OSError("connection refused")
        orig = mod._rpc
        mod._rpc = boom
        try:
            out = run(msf_status(MsfConn(host="127.0.0.1", password="x")))
        finally:
            mod._rpc = orig
        self.assertFalse(out["available"])
        self.assertIn("could not reach", out["reason"])


if __name__ == "__main__":
    unittest.main()
