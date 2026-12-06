"""
Recon Engine - Orchestrates subdomain/IP/port/endpoint/directory discovery.

Stages (reported via progress_callback): authorizing -> resolving ->
subdomain_enum -> port_scan -> endpoint_discovery -> aggregating -> complete.

Gate 1 (non-negotiable, checked before any network I/O): the target must be
an active row in authorized_targets. Mirrors siorf/exploitation/poc_runner.py's
authorization gate exactly - nothing here resolves, connects, or probes a
target that isn't explicitly authorized for this engagement.
"""

import asyncio
import os
import socket
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from siorf.recon.dir_bruteforce import DirectoryBruteforcer
from siorf.recon.endpoint_discovery import EndpointDiscoverer
from siorf.recon.models import ReconResult
from siorf.recon.port_scanner import PortScanner
from siorf.recon.subdomain_enum import SubdomainEnumerator
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.utils.logger import Logger
from siorf.utils.scope_validator import ScopeValidator

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]


class ReconError(Exception):
    """Raised when a recon run cannot proceed (authorization, disabled, etc.)."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


class ReconEngine:
    """
    Runs subdomain/IP/port/endpoint/directory discovery against a single
    authorized target. Never touches a target that isn't an active row in
    authorized_targets.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None, authorized_targets_repo=None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.authorized_targets_repo = authorized_targets_repo

        self.enabled = bool(self.config.get("enabled", True))
        self.port_scan_enabled = bool(self.config.get("port_scan_enabled", True))
        self.endpoint_discovery_enabled = bool(self.config.get("endpoint_discovery_enabled", True))
        self.dir_bruteforce_enabled = bool(self.config.get("dir_bruteforce_enabled", True))
        self.vhost_enum_enabled = bool(self.config.get("vhost_enum_enabled", True))
        self.browser_crawl_enabled = bool(self.config.get("browser_crawl_enabled", True))
        self.nuclei_enabled = bool(self.config.get("nuclei_enabled", True))
        passive_config = self.config.get("passive", {})
        self.asn_lookup_enabled = bool(passive_config.get(
            "asn_lookup_enabled", os.getenv("SIORF_RECON_ASN_LOOKUP_ENABLED", "true").lower() == "true"
        ))
        self.whois_rdap_enabled = bool(passive_config.get(
            "whois_rdap_enabled", os.getenv("SIORF_RECON_WHOIS_RDAP_ENABLED", "true").lower() == "true"
        ))
        self.dns_history_enabled = bool(passive_config.get(
            "dns_history_enabled", os.getenv("SIORF_RECON_DNS_HISTORY_ENABLED", "false").lower() == "true"
        ))
        self.ct_lookup_enabled = bool(passive_config.get(
            "ct_lookup_enabled",
            os.getenv("SIORF_RECON_CT_LOOKUP_ENABLED", "true").lower() == "true",
        ))
        self.passive_config = passive_config

    async def run_recon(
        self,
        target: str,
        options: Optional[Dict[str, Any]] = None,
        progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("authorizing", 0.02)

        if not self.enabled:
            raise ReconError("recon_disabled", "Recon module is disabled on this instance")

        if not target or not target.strip():
            raise ReconError("invalid_target", "Target must not be empty")

        if self.authorized_targets_repo is None:
            raise ReconError("no_authorization_repo", "Authorized targets repository not configured")

        from siorf.core.target_authorization import authorize_target, RECON

        decision = await authorize_target(
            self.authorized_targets_repo, target, operation=RECON, soft_resolution=True)
        if not decision.allowed:
            self.logger.warning("Recon denied: %s (%s)", target, decision.reason)
            msg = (f"{target} is not an authorized target"
                   if decision.code == "not_authorized"
                   else f"{target} refused by target authorization: {decision.reason}")
            raise ReconError("target_not_authorized", msg)
        authorized_row = decision.matched_record or {"target": self._extract_domain(target)}

        domain = self._extract_domain(target)
        scope_validator = ScopeValidator(config={"hackerone_mode": False, "allow_subdomains": True})
        scope_validator.add_domain(authorized_row["target"])

        result = ReconResult(target=domain)

        report("resolving", 0.05)
        result.root_ips = await self._resolve(domain)

        report("subdomain_enum", 0.15)
        enumerator = SubdomainEnumerator(config=self.config)
        result.subdomains = await enumerator.enumerate(domain, scope_validator)

        hosts_to_probe = [(domain, result.root_ips)] + [
            (sub.name, sub.ips) for sub in result.subdomains if sub.ips
        ]

        if self.port_scan_enabled:
            report("port_scan", 0.45)
            result.ports = await self._scan_ports(hosts_to_probe)
        else:
            report("port_scan", 0.45)

        if self.endpoint_discovery_enabled or self.dir_bruteforce_enabled:
            report("endpoint_discovery", 0.65)
            web_hosts = self._web_hosts(hosts_to_probe, result.ports)
            if self.endpoint_discovery_enabled:
                result.endpoints, result.secrets, result.parameters = await self._discover_endpoints(web_hosts)
            if self.dir_bruteforce_enabled:
                result.directories = await self._bruteforce_dirs(web_hosts)
            if self.vhost_enum_enabled and result.root_ips:
                result.vhosts = await self._enumerate_vhosts(result.root_ips, domain, result.subdomains)
            if self.browser_crawl_enabled and web_hosts:
                report("browser_crawl", 0.7)
                await self._browser_crawl(web_hosts, result)
            if self.nuclei_enabled and web_hosts:
                report("vuln_templates", 0.75)
                result.nuclei_findings = await self._run_nuclei(web_hosts)

        if (
            self.asn_lookup_enabled
            or self.whois_rdap_enabled
            or self.dns_history_enabled
            or self.ct_lookup_enabled
        ):
            report("passive_enrichment", 0.8)
            await self._enrich_passive(result, domain)

        report("aggregating", 0.9)
        result.counts = {
            "subdomains": len(result.subdomains),
            "open_ports": len(result.ports),
            "endpoints": len(result.endpoints),
            "directories": len(result.directories),
            "secrets": len(result.secrets),
            "parameters": len(result.parameters),
            "vhosts": len(result.vhosts),
            "nuclei_findings": len(result.nuclei_findings),
        }
        result.summary = self._build_summary(result)

        report("complete", 1.0)

        return {
            "target": result.target,
            "root_ips": result.root_ips,
            "subdomains": [
                {"name": s.name, "ips": s.ips, "discovered_via": s.discovered_via,
                 "depth": s.depth, "parent": s.parent}
                for s in result.subdomains
            ],
            "ports": [
                {"ip": p.ip, "port": p.port, "state": p.state,
                 "service_guess": p.service_guess, "host": p.host}
                for p in result.ports
            ],
            "endpoints": [
                {"url": e.url, "method": e.method, "status_code": e.status_code,
                 "content_length": e.content_length, "source": e.source}
                for e in result.endpoints
            ],
            "directories": [
                {"url": d.url, "status_code": d.status_code, "source": d.source}
                for d in result.directories
            ],
            "secrets": [
                {"kind": s.kind, "redacted": s.redacted, "source": s.source,
                 "confidence": s.confidence, "context": s.context}
                for s in result.secrets
            ],
            "parameters": result.parameters,
            "vhosts": [
                {"ip": v.ip, "hostname": v.hostname, "status_code": v.status_code,
                 "content_length": v.content_length, "reason": v.reason}
                for v in result.vhosts
            ],
            "nuclei_findings": result.nuclei_findings,
            "counts": result.counts,
            "summary": result.summary,
            "asn_ranges": result.asn_ranges,
            "whois_info": result.whois_info,
            "dns_history": result.dns_history,
            "certificate_transparency": result.certificate_transparency,
        }

    async def _enrich_passive(self, result: ReconResult, domain: str) -> None:
        """
        Attach CT, ASN/IP-range, WHOIS/RDAP, and (if configured) DNS-history
        data - see siorf/recon/passive_sources.py. Each source is independently
        best-effort: a failure in one must not block the others.
        """
        from siorf.recon.passive_sources import (
            asn_ip_ranges_lookup,
            certificate_transparency_lookup,
            dns_history_lookup,
            whois_rdap_lookup,
        )

        if self.ct_lookup_enabled:
            try:
                result.certificate_transparency = await certificate_transparency_lookup(
                    domain, config=self.passive_config
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("CT lookup failed for %s: %s", domain, exc)

        if self.asn_lookup_enabled and result.root_ips:
            asn_results = []
            for ip in result.root_ips[:5]:
                try:
                    asn_results.append(await asn_ip_ranges_lookup(ip, config=self.passive_config))
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug("ASN lookup failed for %s: %s", ip, exc)
            result.asn_ranges = asn_results

        if self.whois_rdap_enabled:
            try:
                result.whois_info = await whois_rdap_lookup(domain, config=self.passive_config)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("WHOIS/RDAP lookup failed for %s: %s", domain, exc)

        if self.dns_history_enabled:
            try:
                result.dns_history = await dns_history_lookup(domain, config=self.passive_config)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("DNS history lookup failed for %s: %s", domain, exc)

    async def _resolve(self, domain: str) -> List[str]:
        loop = asyncio.get_event_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(domain, None, family=socket.AF_INET), timeout=5.0
            )
            return sorted({info[4][0] for info in infos})
        except Exception:
            return []

    async def _scan_ports(self, hosts_to_probe) -> List:
        scanner = PortScanner(config=self.config)
        all_results = []
        seen_ips = set()
        for host, ips in hosts_to_probe:
            for ip in ips:
                if ip in seen_ips:
                    continue
                seen_ips.add(ip)
                all_results.extend(await scanner.scan(ip, host=host))
        return all_results

    def _web_hosts(self, hosts_to_probe, ports) -> List[str]:
        open_by_ip = {}
        for p in ports:
            open_by_ip.setdefault(p.ip, set()).add(p.port)

        web_hosts = []
        for host, ips in hosts_to_probe:
            for ip in ips:
                open_ports = open_by_ip.get(ip, set())
                if 443 in open_ports:
                    web_hosts.append(f"https://{host}")
                    break
                if 80 in open_ports:
                    web_hosts.append(f"http://{host}")
                    break
        return web_hosts

    async def _discover_endpoints(self, web_hosts: List[str]) -> Tuple[List, List, List]:
        """Returns (endpoints, leaked-secrets, param-names) across all web hosts."""
        from siorf.recon.models import SecretFinding

        discoverer = EndpointDiscoverer(config=self.config)
        all_results = []
        secrets: List[SecretFinding] = []
        parameters: List[str] = []
        for base_url in web_hosts:
            all_results.extend(await discoverer.discover(base_url))
            for s in discoverer.secrets:
                secrets.append(SecretFinding(
                    kind=s.kind, redacted=s.redacted, source=s.source,
                    confidence=s.confidence, context=s.context,
                ))
            parameters.extend(discoverer.parameters)
            discoverer.secrets = []
            discoverer.parameters = []
        parameters = list(dict.fromkeys(parameters))
        return all_results, secrets, parameters

    async def _enumerate_vhosts(self, root_ips: List[str], domain: str, subdomains: List) -> List:
        """Probe candidate Host headers against each root IP to surface virtual
        hosts not exposed via DNS. Candidate names = discovered subdomains plus a
        small high-value wordlist under the authorized apex domain."""
        from siorf.recon.models import VhostFinding
        from siorf.recon.vhost_enum import VhostScanner

        extra_words = [
            "admin", "staging", "dev", "test", "internal", "intranet", "api",
            "portal", "beta", "uat", "qa", "old", "legacy", "backup", "jenkins",
            "gitlab", "grafana", "kibana", "vpn", "secure", "private",
        ]
        candidates = [domain] + [s.name for s in subdomains]
        candidates += [f"{w}.{domain}" for w in extra_words]
        candidates = list(dict.fromkeys(candidates))

        findings: List[VhostFinding] = []
        for ip in root_ips[:5]:  # bound fan-out to the primary root IPs
            try:
                for v in await VhostScanner(config=self.config).scan(ip, candidates):
                    findings.append(VhostFinding(
                        ip=v.ip, hostname=v.hostname, status_code=v.status_code,
                        content_length=v.content_length, reason=v.reason,
                    ))
            except Exception as exc:  # noqa: BLE001
                logger.debug("vhost scan failed for %s: %s", ip, exc)
        return findings

    async def _browser_crawl(self, web_hosts: List[str], result) -> None:
        """Render each web host in headless Chromium (Playwright) and harvest the
        client-side routes, form actions and dynamically-injected script bundles
        that a static HTML crawl never sees. JS-rendered scripts are run through
        the same js_extract pass so SPA endpoints/secrets/params are captured."""
        from urllib.parse import urljoin, urlparse

        from siorf.recon.endpoint_discovery import _MAX_JS_BYTES
        from siorf.recon.js_extract import (
            extract_endpoints_from_js, extract_params_from_js, extract_secrets_from_js,
        )
        from siorf.recon.models import EndpointResult, SecretFinding

        try:
            from siorf.discovery.browser_crawler import BrowserCrawler
        except Exception as exc:  # noqa: BLE001
            logger.debug("BrowserCrawler unavailable: %s", exc)
            return

        existing = {e.url for e in result.endpoints}
        crawl_cfg = dict(self.config)
        crawl_cfg.setdefault("browser_crawl", {"max_pages": 12, "max_depth": 2, "timeout_ms": 15000})
        seen_scripts: set = set()

        for base_url in web_hosts[:5]:
            origin = urlparse(base_url)
            crawler = BrowserCrawler(config=crawl_cfg)
            crawler.set_scope([origin.netloc])
            if not getattr(crawler, "available", False):
                logger.debug("Playwright not available; skipping browser crawl")
                return
            try:
                pages = await crawler.crawl(base_url, max_depth=crawl_cfg["browser_crawl"]["max_depth"])
            except Exception as exc:  # noqa: BLE001
                logger.debug("browser crawl failed for %s: %s", base_url, exc)
                continue

            script_urls: List[str] = []
            for page in pages or []:
                for link in (getattr(page, "links", None) or []):
                    p = urlparse(urljoin(base_url, link))
                    if p.netloc == origin.netloc and p.path and p.path != "/":
                        url = f"{p.scheme}://{p.netloc}{p.path}"
                        if url not in existing:
                            existing.add(url)
                            result.endpoints.append(EndpointResult(url=url, source="browser"))
                for form in (getattr(page, "forms", None) or []):
                    action = form.get("action") if isinstance(form, dict) else None
                    if action:
                        p = urlparse(urljoin(base_url, action))
                        if p.netloc == origin.netloc and p.path and p.path != "/":
                            url = f"{p.scheme}://{p.netloc}{p.path}"
                            if url not in existing:
                                existing.add(url)
                                result.endpoints.append(EndpointResult(
                                    url=url, method=(form.get("method") or "GET").upper(), source="browser"))
                for src in (getattr(page, "scripts", None) or []):
                    su = urljoin(base_url, src)
                    sp = urlparse(su)
                    if sp.netloc == origin.netloc and sp.path.lower().endswith(".js") and su not in seen_scripts:
                        seen_scripts.add(su)
                        script_urls.append(su)

            # Fetch the browser-discovered bundles and mine them (reuses the
            # js_extract pass so dynamically-injected scripts are covered too).
            if script_urls:
                from siorf.utils.http_client import HTTPClient
                http = HTTPClient(config={"timeout": 10.0, "max_retries": 1})
                for su in script_urls[:20]:
                    try:
                        resp = await http.get(su, allow_redirects=True)
                    except Exception:
                        continue
                    if resp.status_code >= 400 or not resp.body:
                        continue
                    text = resp.body[:_MAX_JS_BYTES].decode("utf-8", errors="ignore")
                    for p in extract_endpoints_from_js(text):
                        u = urljoin(base_url, p)
                        pp = urlparse(u)
                        if pp.netloc == origin.netloc and pp.path and pp.path != "/":
                            url = f"{pp.scheme}://{pp.netloc}{pp.path}"
                            if url not in existing:
                                existing.add(url)
                                result.endpoints.append(EndpointResult(url=url, source="browser-js"))
                    result.parameters = list(dict.fromkeys(result.parameters + extract_params_from_js(text)))
                    for s in extract_secrets_from_js(text, source=su):
                        result.secrets.append(SecretFinding(
                            kind=s.kind, redacted=s.redacted, source=s.source,
                            confidence=s.confidence, context=s.context))
                await http.close()

        # De-duplicate secrets again after the browser pass.
        dedup = {}
        for s in result.secrets:
            dedup.setdefault((s.kind, s.redacted), s)
        result.secrets = list(dedup.values())

    async def _run_nuclei(self, web_hosts: List[str]) -> List[Dict[str, Any]]:
        """Run ProjectDiscovery nuclei against each authorized web host with a
        non-destructive template policy, returning normalized findings. Blocking
        subprocess is offloaded so it never stalls the event loop."""
        from siorf.attack_engine.nuclei_adapter import nuclei_available, run_nuclei_scan

        if not nuclei_available().get("available"):
            logger.info("nuclei binary unavailable; skipping recon vuln-template stage")
            return []

        nuclei_cfg = dict(self.config.get("nuclei") or {})
        # Safety: never run denial-of-service, brute-force, intrusive or fuzzing
        # templates from recon. Operators can widen this via config.
        extra = list(nuclei_cfg.get("extra_args") or [])
        if "-etags" not in extra and "-exclude-tags" not in extra:
            extra += ["-etags", nuclei_cfg.get("exclude_tags", "dos,intrusive,brute-force,fuzz")]
        nuclei_cfg["extra_args"] = extra
        nuclei_cfg.setdefault("severity", "info,low,medium,high,critical")
        nuclei_cfg.setdefault("timeout_seconds", float(self.config.get("nuclei_timeout_seconds", 600.0)))

        findings: List[Dict[str, Any]] = []
        for base_url in web_hosts[:10]:
            try:
                res = await asyncio.to_thread(run_nuclei_scan, base_url, nuclei_cfg)
            except Exception as exc:  # noqa: BLE001
                logger.debug("nuclei scan failed for %s: %s", base_url, exc)
                continue
            for f in res.get("findings") or []:
                if isinstance(f, dict):
                    f.setdefault("target", base_url)
                    findings.append(f)
        return findings

    async def _bruteforce_dirs(self, web_hosts: List[str]) -> List:
        bruteforcer = DirectoryBruteforcer(config=self.config)
        all_results = []
        for base_url in web_hosts:
            all_results.extend(await bruteforcer.discover(base_url))
        return all_results

    @staticmethod
    def _extract_domain(target: str) -> str:
        return AuthorizedTargetsRepository._extract_domain(target)

    def _build_summary(self, result: ReconResult) -> str:
        parts = []
        if result.counts.get("subdomains"):
            parts.append(f"{result.counts['subdomains']} subdomain(s)")
        if result.counts.get("open_ports"):
            parts.append(f"{result.counts['open_ports']} open port(s)")
        if result.counts.get("endpoints"):
            parts.append(f"{result.counts['endpoints']} endpoint(s)")
        if result.counts.get("directories"):
            parts.append(f"{result.counts['directories']} director{'y' if result.counts['directories'] == 1 else 'ies'}")
        if result.counts.get("vhosts"):
            parts.append(f"{result.counts['vhosts']} virtual host(s)")
        if result.counts.get("nuclei_findings"):
            parts.append(f"{result.counts['nuclei_findings']} nuclei finding(s)")
        if result.counts.get("parameters"):
            parts.append(f"{result.counts['parameters']} parameter(s)")
        if result.counts.get("secrets"):
            parts.append(f"{result.counts['secrets']} leaked secret(s)")
        if not parts:
            return f"Recon complete for {result.target}: no findings."
        return f"Recon complete for {result.target}: " + ", ".join(parts) + "."
