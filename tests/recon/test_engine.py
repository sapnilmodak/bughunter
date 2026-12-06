"""
Tests for siorf.recon.engine.ReconEngine orchestration.

Boundaries mocked:
- authorized_targets_repo.is_authorized (AsyncMock) - never touches a real DB.
- DNS resolution (asyncio.BaseEventLoop.getaddrinfo).
- SubdomainEnumerator.enumerate / PortScanner.scan / EndpointDiscoverer.discover /
  DirectoryBruteforcer.discover / passive_sources lookups - each sub-scanner is
  patched at its class method so engine.py's orchestration logic (stage
  sequencing, web_hosts derivation, aggregation/counts/summary) is exercised
  without hitting the network boundaries already covered by their own test files.
"""
import socket
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from siorf.recon.engine import ReconEngine, ReconError
from siorf.recon.models import PortResult, Subdomain


def _fake_authorized_repo(is_authorized=True, row=None):
    repo = MagicMock()
    repo.is_authorized = AsyncMock(
        return_value=(is_authorized, row or {"target": "example.com"} if is_authorized else None)
    )
    return repo


async def _fake_getaddrinfo(name, port, family=None, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 0))]


def _dns_patch(side_effect=None):
    """
    patch(..., side_effect=...) wraps the replacement in a Mock that absorbs
    the implicit `self` from the unbound BaseEventLoop.getaddrinfo call;
    patch(..., new=...) does not, so `new=` must never be used for this target.
    """
    return patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=side_effect or _fake_getaddrinfo)


@pytest.mark.asyncio
async def test_run_recon_denies_unauthorized_target_before_any_network_io():
    repo = _fake_authorized_repo(is_authorized=False)
    engine = ReconEngine(config={}, authorized_targets_repo=repo)

    def _unexpected_call(*args, **kwargs):
        raise AssertionError("DNS resolution must not be attempted for an unauthorized target")

    with _dns_patch(side_effect=_unexpected_call) as mock_dns:
        with pytest.raises(ReconError) as exc_info:
            await engine.run_recon("evil.example.com")

    assert exc_info.value.code == "target_not_authorized"
    mock_dns.assert_not_called()


@pytest.mark.asyncio
async def test_run_recon_raises_when_disabled():
    repo = _fake_authorized_repo(is_authorized=True)
    engine = ReconEngine(config={"enabled": False}, authorized_targets_repo=repo)

    with pytest.raises(ReconError) as exc_info:
        await engine.run_recon("example.com")

    assert exc_info.value.code == "recon_disabled"
    repo.is_authorized.assert_not_called()


@pytest.mark.asyncio
async def test_run_recon_raises_on_empty_target():
    repo = _fake_authorized_repo()
    engine = ReconEngine(config={}, authorized_targets_repo=repo)

    with pytest.raises(ReconError) as exc_info:
        await engine.run_recon("   ")

    assert exc_info.value.code == "invalid_target"


@pytest.mark.asyncio
async def test_run_recon_raises_when_no_authorization_repo_configured():
    engine = ReconEngine(config={}, authorized_targets_repo=None)

    with pytest.raises(ReconError) as exc_info:
        await engine.run_recon("example.com")

    assert exc_info.value.code == "no_authorization_repo"


@pytest.mark.asyncio
async def test_run_recon_full_success_path_aggregates_all_stages():
    """Successful path: every stage's mocked findings surface in the final dict with correct counts/summary."""
    repo = _fake_authorized_repo(is_authorized=True, row={"target": "example.com"})
    engine = ReconEngine(
        config={
            "port_scan_enabled": True,
            "endpoint_discovery_enabled": True,
            "dir_bruteforce_enabled": True,
            "passive": {"asn_lookup_enabled": True, "whois_rdap_enabled": True, "dns_history_enabled": False},
        },
        authorized_targets_repo=repo,
    )

    fake_subdomain = Subdomain(name="www.example.com", ips=["5.6.7.8"], discovered_via="wordlist", depth=0)

    async def fake_scan(ip, host=""):
        return [PortResult(ip=ip, port=443, state="open", service_guess="https", host=host)]

    progress_events = []

    def progress_callback(stage, pct):
        progress_events.append((stage, pct))

    with _dns_patch():
        with patch(
            "siorf.recon.subdomain_enum.SubdomainEnumerator.enumerate",
            new=AsyncMock(return_value=[fake_subdomain]),
        ):
            with patch(
                "siorf.recon.port_scanner.PortScanner.scan",
                new=AsyncMock(side_effect=fake_scan),
            ):
                with patch(
                    "siorf.recon.endpoint_discovery.EndpointDiscoverer.discover",
                    new=AsyncMock(return_value=[]),
                ) as mock_endpoints:
                    with patch(
                        "siorf.recon.dir_bruteforce.DirectoryBruteforcer.discover",
                        new=AsyncMock(return_value=[]),
                    ) as mock_dirs:
                        with patch(
                            "siorf.recon.passive_sources.asn_ip_ranges_lookup",
                            new=AsyncMock(return_value={"query": "1.2.3.4", "asn": 64500}),
                        ):
                            with patch(
                                "siorf.recon.passive_sources.whois_rdap_lookup",
                                new=AsyncMock(return_value={"domain": "example.com", "registrar": "Example Inc."}),
                            ):
                                result = await engine.run_recon(
                                    "https://example.com/", progress_callback=progress_callback
                                )

    assert result["target"] == "example.com"
    assert result["root_ips"] == ["1.2.3.4"]
    assert result["subdomains"][0]["name"] == "www.example.com"
    # PortScanner.scan is invoked once per unique IP (root IP 1.2.3.4 and the
    # subdomain's IP 5.6.7.8), and each mocked call returns [fake_port], so
    # two PortResults are aggregated even though only one port number (443)
    # is exercised.
    assert all(p["port"] == 443 for p in result["ports"])
    assert result["counts"] == {
        "subdomains": 1, "open_ports": 2, "endpoints": 0, "directories": 0,
        "secrets": 0, "parameters": 0, "vhosts": 0, "nuclei_findings": 0,
    }
    assert "1 subdomain(s)" in result["summary"]
    assert result["asn_ranges"] == [{"query": "1.2.3.4", "asn": 64500}]
    assert result["whois_info"]["registrar"] == "Example Inc."
    assert result["dns_history"] is None

    # Web host derivation: port 443 open on both root and subdomain IPs ->
    # both surfaced as https:// targets for endpoint/dir probes. discover()
    # is called once per web_host by _discover_endpoints/_bruteforce_dirs,
    # so with two web hosts each mock is invoked twice.
    assert mock_endpoints.call_count == 2
    assert mock_dirs.call_count == 2
    endpoint_hosts = {call.args[0] for call in mock_endpoints.call_args_list}
    assert endpoint_hosts == {"https://example.com", "https://www.example.com"}

    stages = [s for s, _ in progress_events]
    assert stages == [
        "authorizing", "resolving", "subdomain_enum", "port_scan",
        "endpoint_discovery", "browser_crawl", "vuln_templates",
        "passive_enrichment", "aggregating", "complete",
    ]


@pytest.mark.asyncio
async def test_run_recon_disabled_substages_are_skipped():
    """port_scan/endpoint/dir disabled via config -> empty results, sub-scanners never invoked."""
    repo = _fake_authorized_repo(is_authorized=True, row={"target": "example.com"})
    engine = ReconEngine(
        config={
            "port_scan_enabled": False,
            "endpoint_discovery_enabled": False,
            "dir_bruteforce_enabled": False,
            "passive": {"asn_lookup_enabled": False, "whois_rdap_enabled": False, "dns_history_enabled": False},
        },
        authorized_targets_repo=repo,
    )

    with _dns_patch():
        with patch(
            "siorf.recon.subdomain_enum.SubdomainEnumerator.enumerate", new=AsyncMock(return_value=[])
        ):
            with patch("siorf.recon.port_scanner.PortScanner.scan", new=AsyncMock()) as mock_scan:
                with patch(
                    "siorf.recon.endpoint_discovery.EndpointDiscoverer.discover", new=AsyncMock()
                ) as mock_endpoints:
                    with patch(
                        "siorf.recon.dir_bruteforce.DirectoryBruteforcer.discover", new=AsyncMock()
                    ) as mock_dirs:
                        result = await engine.run_recon("example.com")

    assert result["ports"] == []
    assert result["endpoints"] == []
    assert result["directories"] == []
    assert result["asn_ranges"] == []
    assert result["whois_info"] is None
    mock_scan.assert_not_called()
    mock_endpoints.assert_not_called()
    mock_dirs.assert_not_called()


@pytest.mark.asyncio
async def test_run_recon_root_dns_resolution_failure_still_completes():
    """Root domain fails to resolve (NXDOMAIN-equivalent) -> empty root_ips, no crash, recon still completes."""
    repo = _fake_authorized_repo(is_authorized=True, row={"target": "example.com"})
    engine = ReconEngine(
        config={
            "port_scan_enabled": True,
            "endpoint_discovery_enabled": False,
            "dir_bruteforce_enabled": False,
            "passive": {"asn_lookup_enabled": False, "whois_rdap_enabled": False, "dns_history_enabled": False},
        },
        authorized_targets_repo=repo,
    )

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=socket.gaierror("nxdomain")):
        with patch(
            "siorf.recon.subdomain_enum.SubdomainEnumerator.enumerate", new=AsyncMock(return_value=[])
        ):
            with patch("siorf.recon.port_scanner.PortScanner.scan", new=AsyncMock(return_value=[])) as mock_scan:
                result = await engine.run_recon("example.com")

    assert result["root_ips"] == []
    assert result["counts"]["open_ports"] == 0
    mock_scan.assert_not_called()  # no IPs at all to scan


@pytest.mark.asyncio
async def test_passive_enrichment_failure_in_one_source_does_not_block_others():
    """ASN lookup raising must not prevent WHOIS from populating (each source independently best-effort)."""
    repo = _fake_authorized_repo(is_authorized=True, row={"target": "example.com"})
    engine = ReconEngine(
        config={
            "port_scan_enabled": False,
            "endpoint_discovery_enabled": False,
            "dir_bruteforce_enabled": False,
            "passive": {"asn_lookup_enabled": True, "whois_rdap_enabled": True, "dns_history_enabled": False},
        },
        authorized_targets_repo=repo,
    )

    with _dns_patch():
        with patch(
            "siorf.recon.subdomain_enum.SubdomainEnumerator.enumerate", new=AsyncMock(return_value=[])
        ):
            with patch(
                "siorf.recon.passive_sources.asn_ip_ranges_lookup",
                new=AsyncMock(side_effect=RuntimeError("boom")),
            ):
                with patch(
                    "siorf.recon.passive_sources.whois_rdap_lookup",
                    new=AsyncMock(return_value={"domain": "example.com", "registrar": "Still Works Inc."}),
                ):
                    result = await engine.run_recon("example.com")

    assert result["asn_ranges"] == []
    assert result["whois_info"]["registrar"] == "Still Works Inc."


def test_extract_domain_from_bare_domain_and_url_and_port():
    assert ReconEngine._extract_domain("example.com") == "example.com"
    assert ReconEngine._extract_domain("https://Example.com/path") == "example.com"
    assert ReconEngine._extract_domain("example.com:8080/path") == "example.com"
    assert ReconEngine._extract_domain("") == ""


def test_build_summary_no_findings():
    engine = ReconEngine(config={}, authorized_targets_repo=None)
    from siorf.recon.models import ReconResult
    result = ReconResult(target="example.com", counts={})
    summary = engine._build_summary(result)
    assert summary == "Recon complete for example.com: no findings."


def test_web_hosts_prefers_https_over_http_and_skips_hosts_with_no_web_ports():
    engine = ReconEngine(config={}, authorized_targets_repo=None)
    hosts_to_probe = [("a.example.com", ["1.1.1.1"]), ("b.example.com", ["2.2.2.2"]), ("c.example.com", ["3.3.3.3"])]
    ports = [
        PortResult(ip="1.1.1.1", port=443, state="open"),
        PortResult(ip="2.2.2.2", port=80, state="open"),
        # 3.3.3.3 has no web ports open
        PortResult(ip="3.3.3.3", port=22, state="open"),
    ]

    web_hosts = engine._web_hosts(hosts_to_probe, ports)

    assert web_hosts == ["https://a.example.com", "http://b.example.com"]
