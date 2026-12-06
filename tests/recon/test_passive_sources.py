"""
Tests for siorf.recon.passive_sources (asn_ip_ranges_lookup, whois_rdap_lookup,
dns_history_lookup).

Network boundary mocked: siorf.utils.http_client.HTTPClient.get / .close
(patched at the class level since each function constructs its own client).
"""
import asyncio
import json
from unittest.mock import AsyncMock, patch

import pytest

from siorf.recon.passive_sources import (
    asn_ip_ranges_lookup,
    crt_sh_lookup,
    dns_history_lookup,
    passive_asm_lookup,
    whois_rdap_lookup,
)
from siorf.utils.http_client import HTTPClient, HTTPResponse


def _resp(status, body=b""):
    return HTTPResponse(status_code=status, headers={}, body=body, url="", elapsed_time=0.001)


# --------------------------------------------------------------------------
# asn_ip_ranges_lookup
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_asn_lookup_parses_successful_ripestat_response():
    body = json.dumps({
        "data": {"asns": [64500], "prefix": "1.2.3.0/24"}
    }).encode()

    with patch.object(HTTPClient, "get", new=AsyncMock(return_value=_resp(200, body))):
        with patch.object(HTTPClient, "close", new=AsyncMock()):
            result = await asn_ip_ranges_lookup("1.2.3.4")

    assert result["error"] is None
    assert result["asn"] == 64500
    assert result["prefixes"] == ["1.2.3.0/24"]
    assert result["query"] == "1.2.3.4"


@pytest.mark.asyncio
async def test_asn_lookup_rejects_non_ip_input_without_http_call():
    """Edge case: a bare domain (not an IP) short-circuits before any HTTP call."""
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock()) as mock_get:
        result = await asn_ip_ranges_lookup("example.com")

    assert result["error"] == "not_an_ip"
    mock_get.assert_not_called()


@pytest.mark.asyncio
async def test_asn_lookup_handles_non_200_response():
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(503, b""))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await asn_ip_ranges_lookup("1.2.3.4")

    assert result["error"] == "http_503"
    assert result["asn"] is None


@pytest.mark.asyncio
async def test_asn_lookup_handles_malformed_json():
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(200, b"{not json"))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await asn_ip_ranges_lookup("1.2.3.4")

    assert result["error"] is not None
    assert result["asn"] is None


@pytest.mark.asyncio
async def test_asn_lookup_handles_request_exception():
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(side_effect=asyncio.TimeoutError("timed out"))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await asn_ip_ranges_lookup("1.2.3.4")

    assert result["error"] is not None


# --------------------------------------------------------------------------
# whois_rdap_lookup
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_whois_rdap_lookup_parses_successful_response():
    body = json.dumps({
        "events": [
            {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2024-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
        ],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]]}
        ],
        "nameservers": [{"ldhName": "ns1.example.com"}, {"ldhName": "ns2.example.com"}],
        "status": ["client transfer prohibited"],
    }).encode()

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(200, body))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await whois_rdap_lookup("example.com")

    assert result["error"] is None
    assert result["created"] == "2010-01-01T00:00:00Z"
    assert result["updated"] == "2024-01-01T00:00:00Z"
    assert result["expires"] == "2030-01-01T00:00:00Z"
    assert result["registrar"] == "Example Registrar Inc."
    assert result["nameservers"] == ["ns1.example.com", "ns2.example.com"]
    assert result["statuses"] == ["client transfer prohibited"]


@pytest.mark.asyncio
async def test_whois_rdap_lookup_handles_non_200_response():
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(404, b""))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await whois_rdap_lookup("nonexistent-domain-xyz.com")

    assert result["error"] == "http_404"
    assert result["registrar"] is None


@pytest.mark.asyncio
async def test_whois_rdap_lookup_handles_missing_optional_fields():
    """Malformed/sparse RDAP body (no events/entities/nameservers) must not raise."""
    body = json.dumps({}).encode()

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(200, body))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await whois_rdap_lookup("example.com")

    assert result["error"] is None
    assert result["registrar"] is None
    assert result["nameservers"] == []
    assert result["statuses"] == []


@pytest.mark.asyncio
async def test_whois_rdap_lookup_handles_request_exception():
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(side_effect=ConnectionRefusedError())):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await whois_rdap_lookup("example.com")

    assert result["error"] is not None


# --------------------------------------------------------------------------
# dns_history_lookup
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dns_history_lookup_returns_unconfigured_without_api_key(monkeypatch):
    """Off-by-default: no API key -> explicit 'unconfigured', zero HTTP calls."""
    monkeypatch.delenv("SIORF_RECON_DNS_HISTORY_API_KEY", raising=False)

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock()) as mock_get:
        result = await dns_history_lookup("example.com")

    assert result["error"] == "unconfigured"
    assert result["records"] == []
    mock_get.assert_not_called()


@pytest.mark.asyncio
async def test_dns_history_lookup_returns_unconfigured_without_provider_url(monkeypatch):
    monkeypatch.delenv("SIORF_RECON_DNS_HISTORY_API_URL", raising=False)

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock()) as mock_get:
        result = await dns_history_lookup(
            "example.com", config={"dns_history_api_key": "fake-key-123"}
        )

    assert result["error"] == "unconfigured"
    mock_get.assert_not_called()


@pytest.mark.asyncio
async def test_dns_history_lookup_parses_successful_response_when_configured():
    body = json.dumps({"records": [{"type": "A", "value": "1.2.3.4"}]}).encode()
    config = {
        "dns_history_api_key": "fake-key-123",
        "dns_history_api_url": "https://history.example/api/{domain}",
    }

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(200, body))) as mock_get:
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await dns_history_lookup("example.com", config=config)

    assert result["error"] is None
    assert result["records"] == [{"type": "A", "value": "1.2.3.4"}]
    called_url = mock_get.call_args[0][0]
    assert called_url == "https://history.example/api/example.com"
    called_headers = mock_get.call_args.kwargs.get("headers")
    assert called_headers == {"Authorization": "Bearer fake-key-123"}


@pytest.mark.asyncio
async def test_dns_history_lookup_handles_rate_limit_response():
    config = {
        "dns_history_api_key": "fake-key-123",
        "dns_history_api_url": "https://history.example/api/{domain}",
    }

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(429, b"rate limited"))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await dns_history_lookup("example.com", config=config)

    assert result["error"] == "http_429"
    assert result["records"] == []


@pytest.mark.asyncio
async def test_dns_history_lookup_handles_non_list_records_field():
    """Malformed body: 'records' is not a list -> coerced to empty list, not raised."""
    config = {
        "dns_history_api_key": "fake-key-123",
        "dns_history_api_url": "https://history.example/api/{domain}",
    }
    body = json.dumps({"records": "not-a-list"}).encode()

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(200, body))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await dns_history_lookup("example.com", config=config)

    assert result["records"] == []
    assert result["error"] is None


# --------------------------------------------------------------------------
# crt_sh_lookup
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_crt_sh_lookup_parses_hostnames():
    body = json.dumps([
        {"name_value": "*.example.com\nwww.example.com"},
        {"name_value": "api.example.com"},
        {"name_value": "other.org"},
    ]).encode()

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(200, body))) as mock_get:
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await crt_sh_lookup("example.com")

    assert result["error"] is None
    assert "www.example.com" in result["hostnames"]
    assert "api.example.com" in result["hostnames"]
    assert "other.org" not in result["hostnames"]
    assert result["entry_count"] == 3
    called_url = mock_get.call_args[0][0]
    assert "crt.sh" in called_url or "%25" in called_url
    assert "output=json" in called_url


@pytest.mark.asyncio
async def test_crt_sh_lookup_rejects_invalid_domain():
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock()) as mock_get:
        result = await crt_sh_lookup("nodots")
    assert result["error"] == "invalid_domain"
    mock_get.assert_not_called()


@pytest.mark.asyncio
async def test_crt_sh_lookup_handles_non_200():
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(503, b""))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await crt_sh_lookup("example.com")
    assert result["error"] == "http_503"
    assert result["hostnames"] == []


@pytest.mark.asyncio
async def test_crt_sh_lookup_handles_html_rate_limit_body():
    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(return_value=_resp(200, b"<html>slow down</html>"))):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await crt_sh_lookup("example.com")
    assert result["error"] == "invalid_json"


# --------------------------------------------------------------------------
# passive_asm_lookup (ASM entrypoint)
# --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_passive_asm_lookup_aggregates_ct_and_rdap():
    ct_body = json.dumps([{"name_value": "www.example.com"}]).encode()
    rdap_body = json.dumps({
        "events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}],
        "entities": [],
        "nameservers": [],
        "status": [],
    }).encode()

    async def _fake_get(url, *args, **kwargs):
        if "crt.sh" in url:
            return _resp(200, ct_body)
        if "rdap" in url:
            return _resp(200, rdap_body)
        return _resp(404, b"")

    with patch("siorf.utils.http_client.HTTPClient.get", new=AsyncMock(side_effect=_fake_get)):
        with patch("siorf.utils.http_client.HTTPClient.close", new=AsyncMock()):
            result = await passive_asm_lookup("example.com")

    assert result["domain"] == "example.com"
    assert "www.example.com" in result["hostnames"]
    assert result["rdap"]["created"] == "2010-01-01T00:00:00Z"
    assert result["certificate_transparency"]["error"] is None
    assert result["dns_history"] is None
