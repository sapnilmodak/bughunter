"""
Tests for siorf.network_discovery.host_discovery - pure CIDR expansion and
TTL-based OS-guess logic. No network I/O involved.
"""
import pytest

from siorf.network_discovery.host_discovery import expand_cidr, guess_os_from_ttl


def test_expand_cidr_small_range_returns_usable_hosts():
    ips, truncated = expand_cidr("192.168.1.0/29", max_hosts=256)
    assert ips == [
        "192.168.1.1", "192.168.1.2", "192.168.1.3",
        "192.168.1.4", "192.168.1.5", "192.168.1.6",
    ]
    assert truncated is False


def test_expand_cidr_bare_ip():
    ips, truncated = expand_cidr("10.0.0.5", max_hosts=256)
    assert ips == ["10.0.0.5"]
    assert truncated is False


def test_expand_cidr_comma_separated_mixed_list():
    ips, truncated = expand_cidr("10.0.0.5, 192.168.1.0/30", max_hosts=256)
    assert "10.0.0.5" in ips
    assert "192.168.1.1" in ips
    assert "192.168.1.2" in ips
    assert truncated is False


def test_expand_cidr_deduplicates():
    ips, truncated = expand_cidr("10.0.0.5,10.0.0.5", max_hosts=256)
    assert ips == ["10.0.0.5"]


def test_expand_cidr_truncates_at_max_hosts():
    ips, truncated = expand_cidr("192.168.1.0/24", max_hosts=10)
    assert len(ips) == 10
    assert truncated is True


def test_expand_cidr_invalid_target_raises_value_error():
    with pytest.raises(ValueError):
        expand_cidr("not-an-ip-or-cidr", max_hosts=256)


@pytest.mark.parametrize("ttl,expected_label", [
    (64, "linux/unix/macos"),
    (55, "linux/unix/macos"),
    (128, "windows"),
    (118, "windows"),
    (255, "network-appliance (cisco/solaris/embedded)"),
    (250, "network-appliance (cisco/solaris/embedded)"),
])
def test_guess_os_from_ttl_maps_common_initial_ttls(ttl, expected_label):
    label, confidence = guess_os_from_ttl(ttl)
    assert label == expected_label
    assert confidence == "low"


def test_guess_os_from_ttl_none_or_zero_returns_empty():
    assert guess_os_from_ttl(None) == ("", "low")
    assert guess_os_from_ttl(0) == ("", "low")
