"""
Passive recon sources - ASN/IP-range lookup, WHOIS/RDAP, DNS-history, and
certificate-transparency (crt.sh).

Unlike subdomain_enum.py's active DNS resolution and the rest of siorf/recon/
(active port scan, endpoint/directory brute-force), these sources never touch
the target itself - they query independent third-party registries/directories
about the target, the same category of source Shodan/Censys-style ASM tools
use to map attack surface before any active probing starts.

ASN/IP-range (RIPEstat), WHOIS/RDAP, and crt.sh CT are keyless, free, JSON
APIs - safe defaults. DNS-history has no equivalent free/keyless source in
wide use; dns_history_lookup only runs if an API key is configured
(SIORF_RECON_DNS_HISTORY_API_KEY), off by default, and returns an
"unconfigured" result rather than silently skipping so callers can surface
why the field is empty.

``passive_asm_lookup`` aggregates CT + RDAP (and optional ASN for resolved
IPs) into a single payload that ASM / attack-surface workflows can call.
"""

import json
import os
from typing import Any, Dict, List, Optional

from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

DEFAULT_RIPESTAT_URL = "https://stat.ripe.net/data/network-info/data.json"
DEFAULT_RIPESTAT_PREFIX_URL = "https://stat.ripe.net/data/announced-prefixes/data.json"
DEFAULT_RDAP_BOOTSTRAP_URL = "https://rdap.org/domain"
DEFAULT_CRT_SH_URL = "https://crt.sh/"


async def certificate_transparency_lookup(
    domain: str, config: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Query crt.sh for certificate-transparency issued names under ``domain``.
    Keyless public API; returns normalized unique hostnames.
    """
    config = config or {}
    result: Dict[str, Any] = {
        "domain": domain,
        "hostnames": [],
        "raw_count": 0,
        "entry_count": 0,
        "error": None,
    }
    domain = (domain or "").strip().lower().lstrip("*.")
    if not domain or "." not in domain:
        result["error"] = "invalid_domain"
        return result

    base = config.get("crt_sh_url", os.getenv("SIORF_RECON_CRT_SH_URL", DEFAULT_CRT_SH_URL)).rstrip("/")
    http_client = HTTPClient(
        config={"timeout": float(config.get("timeout_seconds", 20.0)), "max_retries": 1}
    )
    try:
        response = await http_client.get(f"{base}/?q=%25.{domain}&output=json")
        if response.status_code != 200 or not response.body:
            result["error"] = f"http_{response.status_code}"
            return result
        try:
            data = json.loads(response.body)
        except json.JSONDecodeError:
            result["error"] = "invalid_json"
            return result
        if not isinstance(data, list):
            result["error"] = "unexpected_shape"
            return result
        result["raw_count"] = len(data)
        names: set[str] = set()
        for row in data:
            if not isinstance(row, dict):
                continue
            for field in ("name_value", "common_name"):
                raw = row.get(field)
                if not raw:
                    continue
                for part in str(raw).split("\n"):
                    host = part.strip().lower().lstrip("*.")
                    if not host or "*" in host:
                        continue
                    if host.endswith(domain) or host == domain:
                        names.add(host)
        result["hostnames"] = sorted(names)
        result["entry_count"] = result["raw_count"]
        return result
    except Exception as exc:  # noqa: BLE001
        logger.debug("CT lookup failed for %s: %s", domain, exc)
        result["error"] = str(exc)
        return result
    finally:
        await http_client.close()


async def crt_sh_lookup(domain: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Alias for ``certificate_transparency_lookup`` (crt.sh CT API)."""
    return await certificate_transparency_lookup(domain, config=config)


async def passive_asm_lookup(
    domain: str,
    config: Optional[Dict[str, Any]] = None,
    ips: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Aggregate passive sources for ASM / attack-surface workflows.

    Always runs crt.sh CT + RDAP. Optionally enriches with ASN/prefix data
    for any provided IPs. DNS-history is included only when configured.
    """
    config = config or {}
    domain = (domain or "").strip().lower()

    ct = await crt_sh_lookup(domain, config=config)
    rdap = await whois_rdap_lookup(domain, config=config)

    asn_results: List[Dict[str, Any]] = []
    for ip in (ips or [])[:10]:
        asn_results.append(await asn_ip_ranges_lookup(ip, config=config))

    dns_history: Optional[Dict[str, Any]] = None
    include_dns = bool(
        config.get("include_dns_history")
        or config.get("dns_history_api_key")
        or os.getenv("SIORF_RECON_DNS_HISTORY_API_KEY")
    )
    if include_dns:
        dns_history = await dns_history_lookup(domain, config=config)

    errors = []
    if ct.get("error"):
        errors.append({"source": "crt_sh", "error": ct["error"]})
    if rdap.get("error"):
        errors.append({"source": "rdap", "error": rdap["error"]})
    for asn in asn_results:
        if asn.get("error"):
            errors.append({"source": "asn", "query": asn.get("query"), "error": asn["error"]})
    if dns_history and dns_history.get("error") and dns_history.get("error") != "unconfigured":
        errors.append({"source": "dns_history", "error": dns_history["error"]})

    return {
        "domain": domain,
        "certificate_transparency": ct,
        "rdap": rdap,
        "asn_ranges": asn_results,
        "dns_history": dns_history,
        "hostnames": list(ct.get("hostnames") or []),
        "errors": errors,
    }


async def asn_ip_ranges_lookup(ip_or_domain: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Resolve an IP's ASN and announced prefixes via RIPEstat's public,
    keyless JSON API. If a bare domain is passed instead of an IP, callers
    are expected to resolve it to an IP first (this function does not
    perform DNS resolution itself, to keep it a single-purpose HTTP call
    mirroring subdomain_enum.py's _crt_sh_candidates pattern).
    """
    config = config or {}
    result: Dict[str, Any] = {"query": ip_or_domain, "asn": None, "holder": None, "prefixes": [], "error": None}

    import ipaddress
    try:
        ipaddress.ip_address(ip_or_domain)
    except ValueError:
        result["error"] = "not_an_ip"
        return result

    http_client = HTTPClient(config={"timeout": float(config.get("timeout_seconds", 10.0)), "max_retries": 1})
    try:
        url = config.get("ripestat_network_info_url", os.getenv("SIORF_RECON_RIPESTAT_URL", DEFAULT_RIPESTAT_URL))
        response = await http_client.get(f"{url}?resource={ip_or_domain}")
        if response.status_code != 200 or not response.body:
            result["error"] = f"http_{response.status_code}"
            return result
        data = json.loads(response.body)
        asns = (data.get("data") or {}).get("asns") or []
        prefix = (data.get("data") or {}).get("prefix")
        if asns:
            result["asn"] = asns[0]
        if prefix:
            result["prefixes"].append(prefix)
        return result
    except Exception as exc:  # noqa: BLE001
        logger.debug("ASN lookup failed for %s: %s", ip_or_domain, exc)
        result["error"] = str(exc)
        return result
    finally:
        await http_client.close()


async def whois_rdap_lookup(domain: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    RDAP (RFC 7482/9082) is the standardized, keyless, JSON-based successor
    to text WHOIS - rdap.org runs a bootstrap redirector that forwards to
    the authoritative registry RDAP server for any domain, so one URL
    pattern works across TLDs without per-registry configuration.
    """
    config = config or {}
    result: Dict[str, Any] = {
        "domain": domain, "registrar": None, "created": None, "updated": None,
        "expires": None, "nameservers": [], "statuses": [], "error": None,
    }

    http_client = HTTPClient(config={"timeout": float(config.get("timeout_seconds", 10.0)), "max_retries": 1})
    try:
        base_url = config.get("rdap_bootstrap_url", os.getenv("SIORF_RECON_RDAP_BOOTSTRAP_URL", DEFAULT_RDAP_BOOTSTRAP_URL))
        response = await http_client.get(f"{base_url}/{domain}")
        if response.status_code != 200 or not response.body:
            result["error"] = f"http_{response.status_code}"
            return result
        data = json.loads(response.body)

        for event in data.get("events", []) or []:
            action = event.get("eventAction")
            if action == "registration":
                result["created"] = event.get("eventDate")
            elif action == "last changed":
                result["updated"] = event.get("eventDate")
            elif action == "expiration":
                result["expires"] = event.get("eventDate")

        for entity in data.get("entities", []) or []:
            if "registrar" in (entity.get("roles") or []):
                vcard = entity.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1:
                    for field_entry in vcard[1]:
                        if isinstance(field_entry, list) and field_entry and field_entry[0] == "fn":
                            result["registrar"] = field_entry[3] if len(field_entry) > 3 else None

        result["nameservers"] = [ns.get("ldhName") for ns in data.get("nameservers", []) or [] if ns.get("ldhName")]
        result["statuses"] = data.get("status", []) or []
        return result
    except Exception as exc:  # noqa: BLE001
        logger.debug("RDAP lookup failed for %s: %s", domain, exc)
        result["error"] = str(exc)
        return result
    finally:
        await http_client.close()


async def dns_history_lookup(domain: str, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Historical DNS-record lookup (e.g. past A/CNAME records for a domain,
    useful for finding old/forgotten infrastructure still resolving).
    Unlike ASN and RDAP, there is no free/keyless source in wide production
    use for this - real DNS-history requires a paid provider (SecurityTrails,
    ViewDNS, etc). This function does not hardcode a specific paid vendor;
    it only activates when SIORF_RECON_DNS_HISTORY_API_KEY (or config)
    provides a key, and returns an explicit "unconfigured" result otherwise
    so a caller can tell "no key set" apart from "lookup failed".
    """
    config = config or {}
    api_key = config.get("dns_history_api_key", os.getenv("SIORF_RECON_DNS_HISTORY_API_KEY", ""))
    if not api_key:
        return {"domain": domain, "records": [], "error": "unconfigured", "detail": "SIORF_RECON_DNS_HISTORY_API_KEY not set"}

    provider_url = config.get("dns_history_api_url", os.getenv("SIORF_RECON_DNS_HISTORY_API_URL", ""))
    if not provider_url:
        return {"domain": domain, "records": [], "error": "unconfigured", "detail": "SIORF_RECON_DNS_HISTORY_API_URL not set"}

    http_client = HTTPClient(config={"timeout": float(config.get("timeout_seconds", 10.0)), "max_retries": 1})
    try:
        response = await http_client.get(
            provider_url.format(domain=domain), headers={"Authorization": f"Bearer {api_key}"}
        )
        if response.status_code != 200 or not response.body:
            return {"domain": domain, "records": [], "error": f"http_{response.status_code}"}
        data = json.loads(response.body)
        records = data.get("records") if isinstance(data, dict) else data
        return {"domain": domain, "records": records if isinstance(records, list) else [], "error": None}
    except Exception as exc:  # noqa: BLE001
        logger.debug("DNS history lookup failed for %s: %s", domain, exc)
        return {"domain": domain, "records": [], "error": str(exc)}
    finally:
        await http_client.close()
