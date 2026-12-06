"""Regression tests for the hardcoded-localhost / silent-target-default remediation.

These lock in the section-4 fixes so the silent loopback fallbacks cannot creep
back: generated PoCs must fail closed, shellcode previews must use a labeled
non-routable placeholder, the smuggling probe must refuse a hostless target, and
the SSRF / DDoS-bypass fixtures must be deterministic documentation addresses
rather than random RFC1918 IPs.
"""

from __future__ import annotations

import ast

import pytest


def _make_exploit():
    from siorf.binary_analysis.models import Exploit
    return Exploit(payload=b"\x90\x90ABCD", description="demo overflow", requirements=["x"])


def test_generated_python_poc_fails_closed_no_loopback_default():
    from siorf.binary_analysis.exploit.poc_generator import PoCGenerator
    code = PoCGenerator().generate_python(_make_exploit()).code
    ast.parse(code)  # must be valid Python
    assert "127.0.0.1" not in code
    assert "Refusing to run" in code and "sys.exit(2)" in code


def test_generated_pwntools_poc_requires_explicit_target():
    from siorf.binary_analysis.exploit.poc_generator import PoCGenerator
    code = PoCGenerator().generate_pwntools(_make_exploit(), binary_path="./t").code
    assert "127.0.0.1" not in code
    assert "args.HOST" in code and "refuses to default" in code


def test_generated_c_poc_fails_closed():
    from siorf.binary_analysis.exploit.poc_generator import PoCGenerator
    code = PoCGenerator().generate_c(_make_exploit()).code
    assert "127.0.0.1" not in code
    assert "argc < 3" in code and "Refusing to run" in code


def test_shellcode_templates_use_labeled_nonroutable_placeholder():
    from siorf.binary_analysis.shellcode import templates as T
    assert T.PREVIEW_PLACEHOLDER_HOST == "192.0.2.1"  # RFC 5737, non-routable
    tpls = T.ShellcodeTemplates().list_templates()
    assert tpls, "expected templates to load"
    # No template preview should bake in a loopback callback.
    src = (T.__file__)
    with open(src, encoding="utf-8") as f:
        body = f.read()
    assert '"127.0.0.1"' not in body


def test_smuggling_refuses_hostless_target():
    from siorf.attack_engine.smuggling_engine import SmugglingEngine
    eng = SmugglingEngine(config={"invasive": True})
    with pytest.raises(ValueError):
        eng._parse_target("http:///only-a-path")


def test_smuggling_still_parses_explicit_host():
    from siorf.attack_engine.smuggling_engine import SmugglingEngine
    eng = SmugglingEngine(config={"invasive": True})
    host, port, path, tls = eng._parse_target("https://scope.example:8443/a?b=1")
    assert host == "scope.example" and port == 8443 and tls is True


def test_ssrf_targets_are_deterministic_documentation_addresses():
    from siorf.attack_engine.payload_generator import PayloadGenerator
    gen = PayloadGenerator()
    targets = gen._get_ssrf_targets()
    # canary set present
    for t in ("localhost", "127.0.0.1", "169.254.169.254", "0.0.0.0"):
        assert t in targets
    # internal-range probe content uses RFC 5737 doc ranges, not random RFC1918
    for t in ("192.0.2.1", "198.51.100.1", "203.0.113.1"):
        assert t in targets
    # deterministic across calls
    assert gen._get_ssrf_targets() == targets


def test_ddos_bypass_ips_are_deterministic():
    from siorf.attack_engine.ddos_bypass_engine import DDoSProtectionBypassEngine
    eng = DDoSProtectionBypassEngine()
    ips = eng._get_test_ips()
    assert ips == eng._get_test_ips()  # deterministic
    for t in ("192.0.2.1", "198.51.100.1", "203.0.113.1"):
        assert t in ips


def test_oob_bind_and_answer_validation_fails_closed():
    from siorf.attack_engine.oob_listener import _validate_bind, _validate_dns_answer_ip
    assert _validate_bind("0.0.0.0", 8888, "http") == ("0.0.0.0", 8888)
    assert _validate_dns_answer_ip("127.0.0.1") == "127.0.0.1"
    for host, port in [("example.com", 8888), ("0.0.0.0", 70000), ("", 80)]:
        with pytest.raises(ValueError):
            _validate_bind(host, port, "http")
    for bad in ["", "not-an-ip", "::1", "999.1.1.1"]:
        with pytest.raises(ValueError):
            _validate_dns_answer_ip(bad)
