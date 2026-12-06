"""The authorization check must look at the host a client would really connect to."""

import pytest

from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

extract = AuthorizedTargetsRepository._extract_domain


@pytest.mark.parametrize(
    "value",
    [
        "http://authorized.com:x@evil.com/",
        "http://authorized.com@evil.com/",
        "authorized.com:x@evil.com",
        "http://evil.com\\@authorized.com/",
        "http://authorized.com /x",
        "http://[bad/",
        "",
    ],
)
def test_ambiguous_targets_have_no_host(value):
    assert extract(value) == ""


@pytest.mark.parametrize(
    "value,host",
    [
        ("https://Authorized.com:8443/a?b=c@d", "authorized.com"),
        ("authorized.com:8080/path", "authorized.com"),
        ("sub.authorized.com", "sub.authorized.com"),
        ("http://127.0.0.1:3000", "127.0.0.1"),
        ("http://[::1]:80/", "::1"),
    ],
)
def test_normal_targets(value, host):
    assert extract(value) == host
