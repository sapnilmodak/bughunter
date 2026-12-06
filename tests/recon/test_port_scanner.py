"""
Tests for siorf.recon.port_scanner.PortScanner.

Network boundary mocked: asyncio.open_connection (stdlib TCP connect).
Never opens a real socket.
"""
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from siorf.recon.port_scanner import PortScanner


def _make_writer():
    writer = MagicMock()
    writer.close = MagicMock()
    writer.wait_closed = AsyncMock()
    return writer


@pytest.mark.asyncio
async def test_scan_reports_open_ports_with_service_guess():
    """Successful path: connect succeeds for a subset of ports -> PortResult list, sorted, service-tagged."""
    scanner = PortScanner(config={"port_list": "22,80,9999", "port_scan_concurrency": 5})

    async def fake_open_connection(ip, port, **kwargs):
        if port in (22, 80):
            return AsyncMock(), _make_writer()
        raise ConnectionRefusedError("refused")

    with patch("asyncio.open_connection", side_effect=fake_open_connection):
        results = await scanner.scan("1.2.3.4", host="example.com")

    assert [r.port for r in results] == [22, 80]
    by_port = {r.port: r for r in results}
    assert by_port[22].service_guess == "ssh"
    assert by_port[80].service_guess == "http"
    assert by_port[22].state == "open"
    assert by_port[22].host == "example.com"
    assert by_port[22].ip == "1.2.3.4"


@pytest.mark.asyncio
async def test_scan_handles_all_ports_closed_or_filtered():
    """Every connect attempt fails (refused/timeout) -> empty result, no exception raised."""
    scanner = PortScanner(config={"port_list": "22,80,443"})

    with patch("asyncio.open_connection", side_effect=ConnectionRefusedError("refused")):
        results = await scanner.scan("1.2.3.4")

    assert results == []


@pytest.mark.asyncio
async def test_scan_handles_connect_timeout():
    """A port that hangs past connect_timeout is treated as not-open, not an unhandled exception."""
    scanner = PortScanner(config={"port_list": "8080", "port_connect_timeout": 0.05})

    async def hang(*args, **kwargs):
        await asyncio.sleep(5)

    with patch("asyncio.open_connection", side_effect=hang):
        results = await scanner.scan("1.2.3.4")

    assert results == []


@pytest.mark.asyncio
async def test_scan_unknown_port_has_empty_service_guess():
    scanner = PortScanner(config={"port_list": "54321"})

    with patch("asyncio.open_connection", new=AsyncMock(return_value=(AsyncMock(), _make_writer()))):
        results = await scanner.scan("1.2.3.4")

    assert len(results) == 1
    assert results[0].service_guess == ""


def test_resolve_port_list_top100_default():
    scanner = PortScanner()
    assert scanner.ports[0] == 21
    assert 443 in scanner.ports


def test_resolve_port_list_custom_csv():
    scanner = PortScanner(config={"port_list": "80, 443 ,8080"})
    assert scanner.ports == [80, 443, 8080]


def test_resolve_port_list_malformed_csv_falls_back_to_top100():
    scanner = PortScanner(config={"port_list": "not,a,port,list"})
    assert scanner.ports[0] == 21
    assert len(scanner.ports) > 50


@pytest.mark.asyncio
async def test_is_open_closes_writer_even_if_wait_closed_raises():
    """wait_closed() raising must not propagate - _is_open should still report True."""
    scanner = PortScanner()
    writer = _make_writer()
    writer.wait_closed = AsyncMock(side_effect=ConnectionResetError("reset"))

    with patch("asyncio.open_connection", new=AsyncMock(return_value=(AsyncMock(), writer))):
        is_open = await scanner._is_open("1.2.3.4", 80)

    assert is_open is True
    writer.close.assert_called_once()
