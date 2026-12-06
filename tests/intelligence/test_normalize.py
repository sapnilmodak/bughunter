import json

import pytest

from siorf.intelligence import normalize as n


class TestIdentity:
    def test_ip_canonical_forms(self):
        assert n.normalize_ip(" 10.0.0.1 ") == "10.0.0.1"
        assert n.normalize_ip("2001:0DB8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"
        assert n.normalize_ip("[::1]") == "::1"
        assert n.normalize_ip("fe80::1%eth0") == "fe80::1"
        for bad in ("", None, "999.1.1.1", "example.com", "1.2.3"):
            assert n.normalize_ip(bad) is None

    def test_hostname_rules_and_ip_is_not_a_hostname(self):
        assert n.normalize_hostname("WWW.Example.COM.") == "www.example.com"
        assert n.normalize_hostname("a_b.example.com") == "a_b.example.com"
        assert n.normalize_hostname("10.0.0.1") is None            # an IP must never become a hostname asset
        for bad in ("", "-bad.example.com", "bad-.example.com", "a..b", "x" * 64 + ".com", "spa ce.com"):
            assert n.normalize_hostname(bad) is None

    def test_host_port_split(self):
        assert n.split_host_port("1.2.3.4:80") == ("1.2.3.4", 80)
        assert n.split_host_port("[::1]:443") == ("::1", 443)
        assert n.split_host_port("example.com") == ("example.com", None)
        assert n.split_host_port("::1") == ("::1", None)           # bare IPv6: colons are not a port
        assert n.split_host_port("h:99999") == (None, None) and n.split_host_port("h:abc") == (None, None)

    def test_url_canonicalisation(self):
        assert n.normalize_url("HTTP://Example.COM:80/a/b?x=1#frag") == ("http://example.com/a/b?x=1", "http://example.com")
        assert n.normalize_url("https://example.com:443")[0] == "https://example.com/"
        assert n.normalize_url("https://example.com:8443/x")[1] == "https://example.com:8443"
        assert n.normalize_url("http://[2001:DB8::1]:8080/")[0] == "http://[2001:db8::1]:8080/"
        assert n.normalize_url("http://a.com/p?b=2&a=1")[0].endswith("?b=2&a=1")   # query order preserved
        for bad in ("ftp://x.com", "javascript:alert(1)", "http://", "not a url", "", None, "http://bad host/"):
            assert n.normalize_url(bad) is None

    def test_different_kinds_never_collide(self):
        # same textual host in different asset kinds yields different canonical forms; merging is a relationship concern
        assert n.normalize_ip("10.0.0.1") != n.normalize_url("http://10.0.0.1")[0]


class TestSeverityAndRefs:
    def test_severity_unknown_is_not_low(self):
        assert [n.normalize_severity(x) for x in ("HIGH", "Informational", "moderate", "", None, "bogus")] == ["high", "info", "medium", "unknown", "unknown", "unknown"]

    def test_refs_validate_and_report_invalid(self):
        cves, cwes, bad = n.extract_refs({"cve": "cve-2021-44228, CVE-2020-1", "cwe": 79, "cwe_ids": ["CWE-89", "cwe-xyz"], "cve_ids": ["CVE-2019-0001"]})
        assert cves == ["CVE-2019-0001", "CVE-2021-44228"] and cwes == ["CWE-79", "CWE-89"]
        assert set(bad) == {"CVE-2020-1", "CWE-XYZ"}                  # reported, not silently dropped
        assert n.extract_refs({}) == ([], [], [])


class TestHashing:
    def test_hash_is_order_independent_and_content_sensitive(self):
        assert n.content_hash({"a": 1, "b": [1, 2]}) == n.content_hash({"b": [1, 2], "a": 1})
        assert n.content_hash({"a": 1}) != n.content_hash({"a": 2})
        assert len(n.content_hash("x")) == 64


class TestRedaction:
    def test_sensitive_keys_and_nested_structures(self):
        out = n.redact({"url": "http://x", "Authorization": "Bearer abcdefghijkl", "headers": {"Cookie": "sid=1", "ok": "v"}, "items": [{"api_key": "k"}]})
        assert out["url"] == "http://x" and out["Authorization"] == n.REDACTED
        assert out["headers"] == {"Cookie": n.REDACTED, "ok": "v"} and out["items"] == [{"api_key": n.REDACTED}]

    def test_secret_patterns_inside_free_text(self):
        text = ("GET / Authorization: Bearer abcDEF1234567890xyz\nkey AKI\x41ABCDEFGHIJKLMNOP\n"
                "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk\n"
                "password=hunter2 and token: 's3cr3t' and api_key=abc123\n"
                "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34Gk\n-----END RSA PRIVATE KEY-----")
        out = n.redact(text)
        for leaked in ("abcDEF1234567890xyz", "AKI\x41ABCDEFGHIJKLMNOP", "dBjftJeZ4CVPmB92", "hunter2", "s3cr3t", "abc123", "MIIBOgIBAAJBAKj34Gk"):
            assert leaked not in out, leaked
        assert "password=" + n.REDACTED in out and "[REDACTED PRIVATE KEY]" in out

    def test_non_secrets_survive_and_inputs_not_mutated(self):
        src = {"endpoint": "/api/v1/users", "note": "the token bucket algorithm", "n": 5}
        before = json.dumps(src)
        out = n.redact(src)
        assert out == src and json.dumps(src) == before and out is not src

    def test_bounds(self):
        assert n.redact("a" * 10000).endswith("…[TRUNCATED]") and len(n.redact("a" * 10000)) < 4100
        deep = cur = {}
        for _ in range(20):
            cur["x"] = {}
            cur = cur["x"]
        assert "TRUNCATED" in json.dumps(n.redact(deep))
        assert len(n.redact(list(range(2000)))) == 500
