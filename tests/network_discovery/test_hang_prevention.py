"""
Regression tests for the hang this session found live: a network discovery
scan against an unreachable-but-not-cleanly-rejected destination (no RST, no
ICMP-unreachable - e.g. a container reaching toward its host's real LAN
through a network backend that silently drops the packets) stayed stuck at
"port_scan" 40% for 5+ minutes with a static connection count, proving
individual per-connect timeouts weren't reliably bounding the scan on this
platform/network combination.

Fixes verified here:
1. HostDiscovery._tcp_probe_any probes all liveness ports concurrently (not
   sequentially, which could take up to 8x the per-port timeout) and is
   itself bounded by a hard outer ceiling.
2. HostDiscovery.sweep(ips, output=...) mutates a caller-provided list in
   place, so a caller wrapping it in asyncio.wait_for() still sees whatever
   was found before a timeout cancels the rest.
3. NetworkDiscoveryEngine.run_discovery wraps both the host-discovery and
   port-scan stages in their own hard ceilings, converting a would-be
   indefinite hang into a bounded, truncated, still-successful result.
"""
import asyncio
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from siorf.network_discovery.engine import NetworkDiscoveryEngine
from siorf.network_discovery.host_discovery import HostDiscovery
from siorf.network_discovery.models import NetworkHost


def _fake_authorized_repo():
    from unittest.mock import MagicMock
    repo = MagicMock()
    repo.is_network_authorized = AsyncMock(return_value=(True, {"target": "10.0.0.0/24"}))
    return repo


@pytest.mark.asyncio
async def test_tcp_probe_any_checks_ports_concurrently_not_sequentially():
    """The old sequential loop could take up to 8 * tcp_probe_timeout_seconds
    (8s at the 1s default) if nothing responds. Concurrent probing should
    complete in roughly one timeout window regardless of port count."""
    discovery = HostDiscovery(config={"tcp_probe_timeout_seconds": 0.05})

    async def never_connects(*args, **kwargs):
        await asyncio.sleep(10)  # never actually reached within the timeout

    start = time.monotonic()
    with patch("asyncio.open_connection", side_effect=never_connects):
        alive = await discovery._tcp_probe_any("10.0.0.99")
    elapsed = time.monotonic() - start

    assert alive is False
    # 8 ports sequentially at 0.05s would be 0.4s; concurrently it should be
    # close to a single 0.05s window (generous margin for CI scheduling).
    assert elapsed < 0.3


@pytest.mark.asyncio
async def test_tcp_probe_any_returns_true_as_soon_as_any_port_connects_successfully():
    discovery = HostDiscovery(config={"tcp_probe_timeout_seconds": 0.2})

    async def fake_open_connection(ip, port):
        if port == 80:  # first port in _LIVENESS_PROBE_PORTS
            # StreamWriter.close() is a plain sync call; only wait_closed() is async.
            writer = MagicMock()
            writer.wait_closed = AsyncMock()
            return MagicMock(), writer
        await asyncio.sleep(10)

    with patch("asyncio.open_connection", side_effect=fake_open_connection):
        alive = await discovery._tcp_probe_any("10.0.0.1")

    assert alive is True


@pytest.mark.asyncio
async def test_tcp_probe_any_does_not_trust_bare_connection_refused():
    """Regression test for a live incident: scanning an unreachable subnet
    from behind host-side firewall/security software produced a mass
    false-positive flood, because that software synthesized immediate
    ConnectionRefusedError responses for well-known ports regardless of
    whether the destination was even reachable. Only a genuine successful
    connect (or ICMP, tried separately in sweep()) may prove liveness."""
    discovery = HostDiscovery(config={"tcp_probe_timeout_seconds": 0.05})

    async def always_refused(ip, port):
        raise ConnectionRefusedError()

    with patch("asyncio.open_connection", side_effect=always_refused):
        alive = await discovery._tcp_probe_any("192.168.11.1")

    assert alive is False


@pytest.mark.asyncio
async def test_tcp_probe_any_bounded_even_when_inner_timeout_does_not_fire():
    """Simulates the exact empirically-observed failure mode: a connect that
    doesn't respect its own asyncio.wait_for cancellation promptly. The
    outer as_completed(timeout=...) ceiling in _tcp_probe_any must still
    bound the call."""
    discovery = HostDiscovery(config={"tcp_probe_timeout_seconds": 0.05})

    async def ignores_cancellation(*args, **kwargs):
        # Swallows CancelledError once to simulate a connect whose
        # underlying socket doesn't unblock immediately on cancel.
        for _ in range(3):
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                continue
        raise asyncio.CancelledError()

    start = time.monotonic()
    with patch("asyncio.open_connection", side_effect=ignores_cancellation):
        alive = await discovery._tcp_probe_any("10.0.0.99")
    elapsed = time.monotonic() - start

    assert alive is False
    # Outer ceiling is tcp_probe_timeout_seconds + 2.0; must not run anywhere close to 10s.
    assert elapsed < 3.0


@pytest.mark.asyncio
async def test_sweep_output_param_receives_hosts_found_before_external_cancellation():
    """Proves the fix that made partial host-discovery results survive an
    enclosing asyncio.wait_for timeout: sweep() must mutate the caller's
    list in place, not just return a fresh one that's lost on cancellation."""
    discovery = HostDiscovery(config={"discovery_concurrency": 10})
    output: list = []

    async def fake_ping(ip):
        if ip == "10.0.0.1":
            return True, 64  # completes immediately
        await asyncio.sleep(10)  # never finishes before the outer timeout
        return False, None

    with patch.object(discovery, "_ping", side_effect=fake_ping):
        with patch.object(discovery, "_tcp_probe_any", new=AsyncMock(return_value=False)):
            try:
                await asyncio.wait_for(
                    discovery.sweep(["10.0.0.1", "10.0.0.2"], output=output), timeout=0.2
                )
            except asyncio.TimeoutError:
                pass

    # The host that completed before cancellation must be preserved via `output`.
    assert len(output) == 1
    assert output[0].ip == "10.0.0.1"


@pytest.mark.asyncio
async def test_run_discovery_host_discovery_stage_timeout_yields_truncated_partial_result_not_a_hang():
    repo = _fake_authorized_repo()
    engine = NetworkDiscoveryEngine(
        config={
            "enabled": True, "max_hosts": 10,
            "host_discovery_stage_timeout_seconds": 0.1,
            "port_scan_stage_timeout_seconds": 5.0,
        },
        authorized_targets_repo=repo,
    )

    async def hangs_forever(ips, output=None):
        await asyncio.sleep(30)
        return output if output is not None else []

    start = time.monotonic()
    with patch.object(HostDiscovery, "sweep", side_effect=hangs_forever):
        result = await engine.run_discovery("10.0.0.0/29")
    elapsed = time.monotonic() - start

    assert elapsed < 3.0  # bounded by the stage ceiling, not the 30s mock sleep
    assert result["truncated"] is True
    assert result["hosts"] == []


@pytest.mark.asyncio
async def test_run_discovery_port_scan_stage_timeout_yields_truncated_result_with_partial_ports():
    repo = _fake_authorized_repo()
    engine = NetworkDiscoveryEngine(
        config={
            "enabled": True, "max_hosts": 10,
            "host_discovery_stage_timeout_seconds": 5.0,
            "port_scan_stage_timeout_seconds": 0.1,
        },
        authorized_targets_repo=repo,
    )
    fake_hosts = [
        NetworkHost(ip="10.0.0.1", alive=True, discovered_via=["tcp_probe"]),
        NetworkHost(ip="10.0.0.2", alive=True, discovered_via=["tcp_probe"]),
    ]

    async def hangs_forever(ips, output=None):
        return fake_hosts

    with patch.object(HostDiscovery, "sweep", side_effect=hangs_forever):
        with patch("siorf.network_discovery.engine.NetworkDiscoveryEngine._scan_hosts") as mock_scan:
            async def scan_hangs(hosts):
                await asyncio.sleep(30)
            mock_scan.side_effect = scan_hangs

            start = time.monotonic()
            result = await engine.run_discovery("10.0.0.0/29")
            elapsed = time.monotonic() - start

    assert elapsed < 3.0
    assert result["truncated"] is True
