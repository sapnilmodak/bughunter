"""Scope must be judged on the host a client connects to, not on a prefix of netloc."""
import pytest

from siorf.utils.scope_validator import ScopeValidator


def _validator():
    return ScopeValidator({"scope": {"domains": ["allowed.com"]}})


@pytest.mark.parametrize("url", [
    "http://allowed.com:x@evil.com/",
    "https://allowed.com:443@evil.com/path",
    "http://evil.com\\@allowed.com/",
    "http:///nohost",
])
def test_host_tricks_are_out_of_scope(url):
    assert _validator().validate_url(url)[0] is False


@pytest.mark.parametrize("url", [
    "http://allowed.com/",
    "https://ALLOWED.com:8443/x",
    "https://user:pw@allowed.com/",
])
def test_real_in_scope_hosts_still_pass(url):
    assert _validator().validate_url(url)[0] is True
