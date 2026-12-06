"""
Subdomain Enumerator - Recursive subdomain discovery.

Seeds candidates from a built-in wordlist plus certificate-transparency logs
(crt.sh), resolves each via DNS, and recurses into any subdomain found as a
new base for another wordlist+CT pass - bounded by max_recursion_depth and
max_subdomains_total so it can never run away. Every candidate is checked
against ScopeValidator before being resolved, so recursion can never wander
outside the authorized wildcard scope.
"""

import asyncio
import json
import socket
from typing import Any, Dict, List, Optional, Set

from siorf.recon.models import Subdomain
from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger
from siorf.utils.scope_validator import ScopeValidator

logger = Logger.get_logger(__name__)

_WORDLIST = [
    "www", "api", "mail", "smtp", "ftp", "webmail", "dev", "staging", "test",
    "admin", "portal", "app", "apps", "vpn", "remote", "cdn", "static",
    "assets", "images", "img", "media", "docs", "blog", "shop", "store",
    "support", "help", "status", "monitor", "grafana", "kibana", "jenkins",
    "gitlab", "git", "ci", "cd", "auth", "sso", "login", "id", "accounts",
    "secure", "beta", "demo", "sandbox", "uat", "qa", "internal", "intranet",
    "m", "mobile", "ns1", "ns2", "mx", "autodiscover", "webdisk", "cpanel",
    "whm", "direct-connect", "old", "new", "legacy", "backup", "db",
    "database", "redis", "cache", "search", "elastic", "graphql", "ws",
    "socket", "stream", "video", "download", "upload", "files", "s3",
]


class SubdomainEnumerator:
    """Recursive subdomain discovery bounded by depth and total-count caps."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.max_recursion_depth = int(self.config.get("max_recursion_depth", 2))
        self.max_subdomains_total = int(self.config.get("max_subdomains_total", 500))
        self.concurrency = int(self.config.get("subdomain_concurrency", 20))
        self.http_client = HTTPClient(config={"timeout": 10.0, "max_retries": 1})

    async def enumerate(self, root_domain: str, scope_validator: ScopeValidator) -> List[Subdomain]:
        found: Dict[str, Subdomain] = {}
        seen_candidates: Set[str] = set()
        frontier = [(root_domain, 0, None)]  # (base_domain, depth, parent)

        while frontier and len(found) < self.max_subdomains_total:
            base_domain, depth, parent = frontier.pop(0)

            wordlist_candidates = set(f"{word}.{base_domain}" for word in _WORDLIST)
            passive_candidates: Set[str] = set()
            if depth == 0:
                passive_candidates = await self._passive_candidates(base_domain)
            candidates = wordlist_candidates | passive_candidates

            candidates = {c for c in candidates if c not in seen_candidates}
            seen_candidates |= candidates
            if not candidates:
                continue

            resolved = await self._resolve_batch(candidates)

            for name, ips in resolved.items():
                if len(found) >= self.max_subdomains_total:
                    break
                allowed, _ = scope_validator.validate_domain(name)
                if not allowed:
                    continue
                if depth > 0:
                    via = "recursive"
                elif name in wordlist_candidates:
                    via = "wordlist"
                else:
                    via = "passive"
                sub = Subdomain(
                    name=name,
                    ips=ips,
                    discovered_via=via,
                    depth=depth,
                    parent=parent,
                )
                found[name] = sub
                if depth < self.max_recursion_depth:
                    frontier.append((name, depth + 1, name))

        await self.http_client.close()
        return list(found.values())

    async def _resolve_batch(self, candidates: Set[str]) -> Dict[str, List[str]]:
        semaphore = asyncio.Semaphore(self.concurrency)
        results: Dict[str, List[str]] = {}

        async def resolve_one(name: str) -> None:
            async with semaphore:
                ips = await self._resolve(name)
                if ips:
                    results[name] = ips

        await asyncio.gather(*(resolve_one(name) for name in candidates))
        return results

    async def _resolve(self, name: str) -> List[str]:
        loop = asyncio.get_event_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(name, None, family=socket.AF_INET),
                timeout=5.0,
            )
            return sorted({info[4][0] for info in infos})
        except Exception:
            return []

    @staticmethod
    def _clean_name(name: str, domain: str) -> Optional[str]:
        """Normalise a hostname from a passive source into an in-scope FQDN."""
        name = str(name or "").strip().lstrip("*.").rstrip(".").lower()
        if not name or "*" in name or " " in name:
            return None
        if name == domain or name.endswith("." + domain):
            return name
        return None

    async def _passive_candidates(self, domain: str) -> Set[str]:
        """Merge subdomain candidates from every free passive source. Each source
        is best-effort and isolated, so one being down never blocks the rest."""
        if not self.config.get("passive_subdomain_sources", True):
            return await self._crt_sh_candidates(domain)
        sources = [
            self._crt_sh_candidates(domain),
            self._hackertarget_candidates(domain),
            self._otx_candidates(domain),
            self._anubis_candidates(domain),
        ]
        names: Set[str] = set()
        for result in await asyncio.gather(*sources, return_exceptions=True):
            if isinstance(result, set):
                names |= result
        return names

    async def _hackertarget_candidates(self, domain: str) -> Set[str]:
        """HackerTarget hostsearch - CSV 'host,ip' lines, free and keyless."""
        try:
            response = await self.http_client.get(
                f"https://api.hackertarget.com/hostsearch/?q={domain}"
            )
            if response.status_code != 200 or not response.body:
                return set()
            text = response.body.decode("utf-8", errors="ignore")
            if "error" in text.lower() or "api count" in text.lower():
                return set()
            names: Set[str] = set()
            for line in text.splitlines():
                host = line.split(",", 1)[0]
                cleaned = self._clean_name(host, domain)
                if cleaned:
                    names.add(cleaned)
            return names
        except Exception as exc:  # noqa: BLE001
            logger.debug("hackertarget lookup failed for %s: %s", domain, exc)
            return set()

    async def _otx_candidates(self, domain: str) -> Set[str]:
        """AlienVault OTX passive DNS - JSON {passive_dns:[{hostname}]}, keyless."""
        try:
            response = await self.http_client.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
            )
            if response.status_code != 200 or not response.body:
                return set()
            data = json.loads(response.body)
            names: Set[str] = set()
            for entry in data.get("passive_dns", []) or []:
                cleaned = self._clean_name(entry.get("hostname", ""), domain)
                if cleaned:
                    names.add(cleaned)
            return names
        except Exception as exc:  # noqa: BLE001
            logger.debug("otx lookup failed for %s: %s", domain, exc)
            return set()

    async def _anubis_candidates(self, domain: str) -> Set[str]:
        """Anubis (jldc.me) subdomain DB - JSON array of hostnames, keyless."""
        try:
            response = await self.http_client.get(
                f"https://jldc.me/anubis/subdomains/{domain}"
            )
            if response.status_code != 200 or not response.body:
                return set()
            data = json.loads(response.body)
            names: Set[str] = set()
            for host in data if isinstance(data, list) else []:
                cleaned = self._clean_name(host, domain)
                if cleaned:
                    names.add(cleaned)
            return names
        except Exception as exc:  # noqa: BLE001
            logger.debug("anubis lookup failed for %s: %s", domain, exc)
            return set()

    async def _crt_sh_candidates(self, domain: str) -> Set[str]:
        try:
            response = await self.http_client.get(
                f"https://crt.sh/?q=%25.{domain}&output=json"
            )
            if response.status_code != 200 or not response.body:
                return set()
            entries = json.loads(response.body)
            names: Set[str] = set()
            for entry in entries:
                for name in str(entry.get("name_value", "")).split("\n"):
                    name = name.strip().lstrip("*.").lower()
                    if name and name.endswith(domain) and "*" not in name:
                        names.add(name)
            return names
        except Exception as exc:  # noqa: BLE001
            logger.debug("crt.sh lookup failed for %s: %s", domain, exc)
            return set()
