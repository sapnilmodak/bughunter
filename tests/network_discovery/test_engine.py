"""
Tests for siorf.network_discovery.engine.NetworkDiscoveryEngine orchestration.

Boundaries mocked:
- authorized_targets_repo.is_network_authorized (AsyncMock) - never touches a real DB.
- HostDiscovery.sweep / NetworkPortScanner.scan_host / UdpProber.probe_host -
  each is patched so engine.py's own gating/sequencing/aggregation logic is
  exercised without hitting any real socket.
"""
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from siorf.network_discovery.engine import NetworkDiscoveryEngine, NetworkDiscoveryError
from siorf.network_discovery.models import NetworkHost, NetworkPortResult


def _fake_authorized_repo(is_authorized=True, row=None):
    repo = MagicMock()
    repo.is_network_authorized = AsyncMock(
        return_value=(is_authorized, row or {"target": "10.0.0.0/24"} if is_authorized else None)
    )
    return repo


@pytest.mark.asyncio
async def test_run_discovery_denies_unauthorized_range_before_any_network_io():
    repo = _fake_authorized_repo(is_authorized=False)
    engine = NetworkDiscoveryEngine(config={"enabled": True}, authorized_targets_repo=repo)

    with patch("siorf.network_discovery.engine.expand_cidr") as mock_expand:
        with pytest.raises(NetworkDiscoveryError) as exc_info:
            await engine.run_discovery("10.0.0.0/24")
        mock_expand.assert_not_called()

    assert exc_info.value.code == "target_not_authorized"


@pytest.mark.asyncio
async def test_run_discovery_raises_when_disabled():
    repo = _fake_authorized_repo(is_authorized=True)
    engine = NetworkDiscoveryEngine(config={"enabled": False}, authorized_targets_repo=repo)

    with pytest.raises(NetworkDiscoveryError) as exc_info:
        await engine.run_discovery("10.0.0.0/24")

    assert exc_info.value.code == "network_discovery_disabled"
    repo.is_network_authorized.assert_not_called()


@pytest.mark.asyncio
async def test_run_discovery_raises_without_authorization_repo():
    engine = NetworkDiscoveryEngine(config={"enabled": True}, authorized_targets_repo=None)

    with pytest.raises(NetworkDiscoveryError) as exc_info:
        await engine.run_discovery("10.0.0.0/24")

    assert exc_info.value.code == "no_authorization_repo"


@pytest.mark.asyncio
async def test_run_discovery_aggregates_hosts_and_ports():
    repo = _fake_authorized_repo(is_authorized=True, row={"target": "10.0.0.0/30"})
    engine = NetworkDiscoveryEngine(
        config={"enabled": True, "port_scan_enabled": True, "max_hosts": 256},
        authorized_targets_repo=repo,
    )

    fake_host = NetworkHost(ip="10.0.0.1", alive=True, discovered_via=["icmp"], ttl=64, os_guess="linux/unix/macos")

    with patch("siorf.network_discovery.engine.HostDiscovery.sweep", new=AsyncMock(return_value=[fake_host])):
        with patch(
            "siorf.network_discovery.engine.NetworkPortScanner.scan_host",
            new=AsyncMock(return_value=[NetworkPortResult(ip="10.0.0.1", port=22, service_guess="ssh")]),
        ):
            with patch("siorf.network_discovery.engine.UdpProber.probe_host", new=AsyncMock(return_value=[])):
                result = await engine.run_discovery("10.0.0.0/30")

    assert result["target"] == "10.0.0.0/30"
    assert result["counts"]["hosts_alive"] == 1
    assert result["counts"]["open_ports"] == 1
    assert result["hosts"][0]["ip"] == "10.0.0.1"
    assert result["hosts"][0]["ports"][0]["port"] == 22


@pytest.mark.asyncio
async def test_run_discovery_invalid_target_raises_after_authorization_check():
    repo = _fake_authorized_repo(is_authorized=True)
    engine = NetworkDiscoveryEngine(config={"enabled": True}, authorized_targets_repo=repo)

    with pytest.raises(NetworkDiscoveryError) as exc_info:
        await engine.run_discovery("not-an-ip")

    assert exc_info.value.code == "invalid_target"
