"""Production scanner module runner.

The runner performs real, safe checks for passive and non-destructive modules
using installed runtime dependencies. Modules that require credentials or
external heavy tools report explicit configuration gaps instead of fabricating
findings.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional
from urllib.parse import urlparse
import xml.etree.ElementTree as ET
import zipfile

import aiohttp
import websockets
import yaml

from .catalog import get_scanner_module
from siorf.finding_validation.proof import attach_proof
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

ProgressCallback = Callable[[str, float], Awaitable[None]]
SUPPRESSED_EXPORT_STATUSES = {"accepted-risk", "accepted_risk", "false-positive", "false_positive", "fixed", "verified"}


class ScannerModuleEngine:
    """Run a scanner module and return normalized evidence."""

    async def run(
        self,
        module_id: str,
        target: str,
        config: Optional[Dict[str, Any]] = None,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> Dict[str, Any]:
        module = get_scanner_module(module_id)
        if not module:
            raise ValueError(f"Unknown scanner module: {module_id}")

        config = self._decrypt_sensitive_config(config or {})
        await self._progress(progress_callback, "validate-inputs", 0.1)
        self._validate_required_inputs(module, target, config)

        from .p0_handlers import P0_HANDLERS
        from .p1_handlers import P1_HANDLERS
        from .p2_handlers import P2_HANDLERS
        from .p3_handlers import P3_HANDLERS
        from .p4_handlers import P4_HANDLERS

        live_handler = (
            P0_HANDLERS.get(module_id)
            or P1_HANDLERS.get(module_id)
            or P2_HANDLERS.get(module_id)
            or P3_HANDLERS.get(module_id)
            or P4_HANDLERS.get(module_id)
        )
        if live_handler:
            await self._progress(progress_callback, "collect-evidence", 0.2)
            real_result = await live_handler(target, config, progress_callback)
            findings = [
                attach_proof(finding, index=index)
                for index, finding in enumerate(real_result["findings"])
            ]
            await self._progress(progress_callback, "normalize-results", 0.9)
            result = {
                "module": module,
                "target": target,
                "config": self._redact_config(config),
                "findings": findings,
                "statistics": real_result["statistics"],
                "execution_summary": real_result.get("execution_summary", {}),
                "sarif": self.to_sarif(module, target, findings),
                "generated_at": time.time(),
                "execution_mode": "live-engine",
                "notes": [],
            }
            await self._progress(progress_callback, "complete", 1.0)
            return result

        await self._progress(progress_callback, "collect-evidence", 0.45)
        findings = [
            attach_proof(finding, index=index)
            for index, finding in enumerate(await self._run_real_checks(module, target, config))
        ]

        await self._progress(progress_callback, "normalize-results", 0.85)
        statistics = self._statistics(findings)
        result = {
            "module": module,
            "target": target,
            "config": self._redact_config(config),
            "findings": findings,
            "statistics": statistics,
            "sarif": self.to_sarif(module, target, findings),
            "generated_at": time.time(),
            "execution_mode": "real-safe-scan",
            "notes": [
                "Findings are generated from collected target evidence or explicit connector requirements.",
                "Credentialed/runtime-only modules return configuration-required evidence until their connector is supplied.",
            ],
        }
        await self._progress(progress_callback, "complete", 1.0)
        return result

    async def _progress(
        self, progress_callback: Optional[ProgressCallback], stage: str, progress: float
    ) -> None:
        if progress_callback:
            await progress_callback(stage, progress)

    def _validate_required_inputs(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> None:
        if not target.strip():
            raise ValueError("target is required")
        aliases = {
            "target_url",
            "target_host",
            "domain",
            "root_domain",
            "graphql_url",
            "websocket_url",
            "api_url",
            "artifact_path",
        }
        missing = []
        for field in module.get("input_schema", {}).get("fields", []):
            if field.get("required") and field["name"] not in config and field["name"] not in aliases:
                missing.append(field["name"])
        if missing:
            raise ValueError(f"Missing required config field(s): {', '.join(missing)}")

    async def _run_real_checks(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        module_id = module["module_id"]
        if module_id == "nuclei-templates":
            return await self._scan_nuclei(module, target, config)
        if module_id == "sqlmap-injection":
            return await self._scan_sqlmap(module, target, config)
        if module_id == "api-security":
            return await self._scan_api_security(module, target, config)
        if module_id in {"security-headers", "tech-fingerprint", "waf-detection-bypass", "wordpress-cms"}:
            return await self._scan_http_surface(module, target, config)
        if module_id == "tls-crypto":
            return await self._scan_tls(module, target, config)
        if module_id == "jwt-oauth-oidc":
            return await self._scan_jwt_oidc(module, target, config)
        if module_id in {"email-security", "dns-security", "subdomain-takeover"}:
            return await self._scan_dns(module, target, config)
        if module_id == "graphql-advanced":
            return await self._scan_graphql(module, target, config)
        if module_id == "websocket-security":
            return await self._scan_websocket(module, target, config)
        if module_id == "object-storage-exposure":
            return await self._scan_object_storage(module, target, config)
        if module_id == "cicd-secrets-misconfig":
            return self._scan_cicd_config(module, target, config)
        if module_id == "llm-api-prompt-injection":
            return await self._scan_llm_api_surface(module, target, config)
        if module_id == "ssrf-deep":
            return await self._scan_ssrf_surface(module, target, config)
        if module_id == "firmware-analysis":
            return self._scan_firmware_artifact(module, target, config)
        if module_id == "fuzz-crash-triage":
            return self._scan_fuzz_crashes(module, target, config)
        if module_id == "business-logic":
            return self._scan_business_logic_journey(module, target, config)
        if module_id == "docker-runtime":
            return await self._scan_docker_runtime(module, target, config)
        if module_id == "kubernetes-runtime":
            return await self._scan_kubernetes_runtime(module, target, config)
        if module_id == "active-directory-ldap":
            return await self._scan_ldap_surface(module, target, config)
        if module_id == "credentialed-infrastructure":
            return await self._scan_credentialed_infrastructure(module, target, config)
        if module_id == "network-device-posture":
            return await self._scan_network_device_posture(module, target, config)
        if module_id == "scap-compliance-audit":
            return await self._scan_scap_compliance(module, target, config)
        if module_id == "malware-scan":
            return await self._scan_malware_artifact(module, target, config)
        if module_id == "vulnerability-plugin-library":
            return self._scan_plugin_library(module, target, config)
        return [self._config_required(module, target, config)]

    async def _scan_nuclei(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Run real nuclei (9000+ templates) and map each match to a finding
        carrying the reproducible PoC (curl command + request/response)."""
        import asyncio as _asyncio
        from siorf.attack_engine.nuclei_adapter import run_nuclei_scan

        url = self._coerce_url(config.get("target_url") or target)
        cfg = {
            "severity": config.get("severity") or "low,medium,high,critical",
            "tags": config.get("tags"),
            "timeout_seconds": float(config.get("timeout_seconds", 1800)),
        }
        # run_nuclei_scan is a blocking subprocess call - keep the loop free.
        result = await _asyncio.to_thread(run_nuclei_scan, url, cfg)
        if not result.get("available"):
            return [self._finding(
                module, "nuclei_unavailable",
                f"nuclei engine not available: {result.get('reason')}",
                "info", "high", url, {"reason": result.get("reason")},
            )]

        findings: List[Dict[str, Any]] = []
        for f in result.get("findings") or []:
            evidence = {
                "template_id": f.get("rule_id"),
                "cve": f.get("cve"), "cwe": f.get("cwe"), "cvss": f.get("cvss"),
                "matched_at": f.get("matched_at"), "tags": f.get("tags"),
                "references": f.get("references"), "template_url": f.get("template_url"),
                "engine": "nuclei",
                "poc": f.get("poc"),  # curl-command + request/response + confirm steps
            }
            finding = self._finding(
                module, str(f.get("rule_id") or "nuclei"),
                str(f.get("name") or f.get("rule_id") or "nuclei finding"),
                str(f.get("severity") or "info"), "high",
                str(f.get("matched_at") or url), evidence,
            )
            if f.get("remediation"):
                finding["remediation"] = str(f["remediation"])
            findings.append(finding)

        if not findings:
            if not result.get("templates_loaded"):
                # Zero templates loaded is a deployment/config fault, not a
                # clean target: say so loudly so it is never mistaken for
                # "nothing found" the way the silent empty-template bug was.
                findings.append(self._finding(
                    module, "nuclei_no_templates",
                    "nuclei has NO templates loaded - CVE/misconfig/exposure "
                    "detection is DISABLED. " + str(result.get("templates_warning") or ""),
                    "medium", "high", url,
                    {"version": result.get("version"),
                     "templates_dir": result.get("templates_dir"),
                     "templates_loaded": result.get("templates_loaded", 0)},
                ))
            else:
                findings.append(self._finding(
                    module, "nuclei_clean",
                    f"nuclei ran (v{result.get('version') or '?'}) with "
                    f"{result.get('templates_loaded')} templates - no template matched this target",
                    "info", "high", url,
                    {"version": result.get("version"),
                     "templates_loaded": result.get("templates_loaded")},
                ))
        return findings

    async def _scan_sqlmap(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Run real sqlmap and map each confirmed injection to a finding with PoC."""
        import asyncio as _asyncio
        from siorf.attack_engine.sqlmap_adapter import run_sqlmap_scan

        url = self._coerce_url(config.get("target_url") or target)
        # --tamper also accepts a path to a Python file, which sqlmap would execute:
        # allow only the names of its bundled scripts.
        tamper = str(config.get("tamper") or "").replace(" ", "")
        if tamper and not re.fullmatch(r"[a-z0-9_]+(,[a-z0-9_]+)*", tamper):
            raise ValueError("tamper must be a comma-separated list of bundled sqlmap tamper script names")
        cfg = {
            "level": config.get("level", 1), "risk": config.get("risk", 1),
            "tamper": tamper or None, "crawl": config.get("crawl"),
            "timeout_seconds": float(config.get("timeout_seconds", 900)),
        }
        result = await _asyncio.to_thread(run_sqlmap_scan, url, cfg)
        if not result.get("available"):
            return [self._finding(module, "sqlmap_unavailable",
                                  f"sqlmap engine not available: {result.get('reason')}",
                                  "info", "high", url, {"reason": result.get("reason")})]
        findings: List[Dict[str, Any]] = []
        for f in result.get("findings") or []:
            evidence = {
                "parameter": f.get("parameter"), "cwe": f.get("cwe"),
                "injection_types": f.get("injection_types"), "engine": "sqlmap",
                "poc": f.get("poc"),
            }
            finding = self._finding(module, str(f.get("rule_id") or "sql_injection"),
                                    str(f.get("name") or "SQL injection"),
                                    str(f.get("severity") or "critical"), "high", url, evidence)
            if f.get("remediation"):
                finding["remediation"] = str(f["remediation"])
            findings.append(finding)
        if not findings:
            findings.append(self._finding(module, "sqlmap_clean",
                                          f"sqlmap ran (v{result.get('version') or '?'}) - no SQL injection confirmed",
                                          "info", "high", url, {"vulnerable": result.get("vulnerable", False)}))
        return findings

    async def _scan_http_surface(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        url = self._coerce_url(config.get("target_url") or target)
        findings: List[Dict[str, Any]] = []
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12)) as session:
            try:
                async with session.get(url, allow_redirects=True) as response:
                    headers = {k.lower(): v for k, v in response.headers.items()}
                    text = await response.text(errors="ignore")
                    final_url = str(response.url)
            except Exception as exc:  # noqa: BLE001
                return [self._finding(module, "http_unreachable", "HTTP target was not reachable", "info", "high", target, {"error": str(exc)})]

        if module["module_id"] == "security-headers":
            required = {
                "content-security-policy": "Content-Security-Policy is missing",
                "strict-transport-security": "HSTS is missing",
                "x-frame-options": "Clickjacking protection header is missing",
                "x-content-type-options": "MIME sniffing protection header is missing",
                "referrer-policy": "Referrer-Policy is missing",
                "permissions-policy": "Permissions-Policy is missing",
            }
            for header, title in required.items():
                if header not in headers:
                    findings.append(self._finding(module, f"missing_{header}", title, "low", "high", final_url, {"header": header}))
            if "*" in headers.get("access-control-allow-origin", ""):
                findings.append(self._finding(module, "cors_wildcard", "CORS allows wildcard origin", "medium", "high", final_url, {"access-control-allow-origin": headers.get("access-control-allow-origin")}))

        if module["module_id"] in {"tech-fingerprint", "wordpress-cms"}:
            fingerprints = self._fingerprint(headers, text)
            severity = "info" if fingerprints else "low"
            findings.append(self._finding(module, "technology_fingerprint", "Technology fingerprints collected", severity, "medium", final_url, {"fingerprints": fingerprints, "server": headers.get("server")}))
            if "wordpress" in {item.lower() for item in fingerprints}:
                for path in ("/wp-json/", "/wp-content/", "/wp-admin/install.php"):
                    findings.append(self._finding(module, f"wordpress_asset_{path.strip('/') or 'root'}", f"WordPress public path should be reviewed: {path}", "info", "medium", final_url, {"path": path}))

        if module["module_id"] == "waf-detection-bypass":
            waf_headers = {k: v for k, v in headers.items() if any(marker in k or marker in v.lower() for marker in ("cf-", "akamai", "sucuri", "imperva", "cloudfront", "x-sucuri", "x-waf"))}
            title = "WAF/CDN fingerprint evidence collected" if waf_headers else "No obvious WAF/CDN fingerprint detected"
            findings.append(self._finding(module, "waf_fingerprint", title, "info", "medium", final_url, {"waf_headers": waf_headers, "status": response.status}))
            if config.get("include_payload_mutations", True):
                findings.extend(await self._probe_waf_bypass_techniques(module, final_url, bool(waf_headers)))

        if not findings:
            findings.append(self._finding(module, "http_surface_checked", "HTTP surface checked without reportable issues", "info", "medium", final_url, {"status": response.status}))
        return findings

    # WAF bypass marker: a benign string that most WAF rulesets flag as a
    # generic XSS/SQLi-shaped probe, but which does nothing if it reaches the
    # origin unfiltered (no script execution, no query semantics). Each
    # technique re-encodes/obfuscates this marker; if the mutated request
    # returns non-blocked (2xx/3xx/4xx-not-403) while the raw marker is
    # blocked, that technique is evidence of a normalization bypass.
    _WAF_PROBE_MARKER = "<script>alert(1)</script>' OR '1'='1"

    def _waf_bypass_techniques(self) -> List[Dict[str, str]]:
        marker = self._WAF_PROBE_MARKER
        return [
            {
                "technique": "url_double_encoding",
                "description": "Double URL-encode the payload so the WAF's single-decode pass sees inert text",
                "payload": marker.replace("<", "%253C").replace(">", "%253E").replace("'", "%2527"),
            },
            {
                "technique": "case_randomization",
                "description": "Mixed-case tag/keyword to evade case-sensitive signature matches",
                "payload": "<ScRiPt>aLeRt(1)</sCrIpT>' Or '1'='1",
            },
            {
                "technique": "inline_comment_injection",
                "description": "SQL inline comments to break up keyword signatures",
                "payload": "'/**/OR/**/'1'='1",
            },
            {
                "technique": "null_byte_injection",
                "description": "Embedded null byte to truncate signature scanning in some WAF parsers",
                "payload": marker.replace("<script>", "%00<script>"),
            },
            {
                "technique": "unicode_normalization",
                "description": "Unicode fullwidth variants that normalize back to ASCII at the origin but not in naive WAF regexes",
                "payload": "＜script＞alert(1)＜/script＞",
            },
            {
                "technique": "whitespace_substitution",
                "description": "Tab/newline in place of spaces to evade whitespace-anchored signatures",
                "payload": "'\tOR\t'1'='1",
            },
            {
                "technique": "html_entity_encoding",
                "description": "HTML entity-encoded tag characters",
                "payload": "&lt;script&gt;alert(1)&lt;/script&gt;",
            },
        ]

    async def _probe_waf_bypass_techniques(
        self, module: Dict[str, Any], target_url: str, waf_present: bool
    ) -> List[Dict[str, Any]]:
        """Send a baseline (unencoded) probe and each bypass-technique variant
        as a query parameter, and compare block/pass behavior. This is
        active-safe: the marker never executes anything, it only carries a
        shape WAF signatures typically flag, so a "pass" only proves the
        request reached the origin unfiltered, not that XSS/SQLi exists."""
        findings: List[Dict[str, Any]] = []
        parsed = urlparse(target_url)
        param = "siorf_waf_probe"
        sep = "&" if parsed.query else "?"

        async def probe(payload: str) -> Optional[Dict[str, Any]]:
            probe_url = f"{target_url}{sep}{param}={payload}"
            try:
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                    async with session.get(probe_url, allow_redirects=False) as resp:
                        return {"status": resp.status, "url": probe_url}
            except Exception as exc:  # noqa: BLE001
                return {"error": str(exc), "url": probe_url}

        def is_blocked(result: Optional[Dict[str, Any]]) -> bool:
            if not result or "error" in result:
                return False
            return result["status"] in (403, 406, 419, 429, 503)

        baseline = await probe(self._WAF_PROBE_MARKER)
        baseline_blocked = is_blocked(baseline)

        if not waf_present and not baseline_blocked:
            findings.append(self._finding(
                module, "waf_bypass_baseline_unblocked",
                "No WAF fingerprint and baseline probe was not blocked; bypass techniques are not meaningful here",
                "info", "medium", target_url, {"baseline": baseline},
            ))
            return findings

        if not baseline_blocked:
            findings.append(self._finding(
                module, "waf_bypass_baseline_passed",
                "WAF fingerprint present but the raw probe marker was not blocked",
                "info", "medium", target_url, {"baseline": baseline},
            ))
            return findings

        bypasses_confirmed = []
        for technique in self._waf_bypass_techniques():
            result = await probe(technique["payload"])
            blocked = is_blocked(result)
            if not blocked:
                bypasses_confirmed.append({**technique, "result": result})

        if bypasses_confirmed:
            findings.append(self._finding(
                module, "waf_bypass_technique_confirmed",
                f"{len(bypasses_confirmed)} WAF normalization-bypass technique(s) reached the origin unblocked "
                "while the raw probe marker was blocked",
                "high", "high", target_url,
                {
                    "baseline": baseline,
                    "confirmed_techniques": bypasses_confirmed,
                    "note": "Marker payload is inert (no script execution / no real SQL injection). "
                    "This proves a WAF signature/normalization gap, not an exploitable vulnerability by itself.",
                },
            ))
        else:
            findings.append(self._finding(
                module, "waf_bypass_techniques_blocked",
                "All tested WAF bypass techniques were blocked consistently with the baseline",
                "info", "high", target_url, {"baseline": baseline, "techniques_tested": len(self._waf_bypass_techniques())},
            ))

        return findings

    async def _scan_api_security(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        spec, source = await self._load_api_spec(target, config)
        spec_endpoints: List[Any] = []

        if spec:
            if self._is_postman_collection(spec):
                findings.extend(self._analyze_postman_collection(module, target, spec, source))
            else:
                findings.extend(self._analyze_openapi_spec(module, target, spec, source))
                spec_endpoints = self._spec_endpoints_for_probing(target, spec)
                if source != "config.spec_content":
                    # A fetched document was not part of the run's target checks: stay on the hosts that were.
                    named = (target, config.get("target_url"), config.get("spec_url"))
                    allowed = {urlparse(self._coerce_url(str(v))).netloc.lower() for v in named if v}
                    spec_endpoints = [e for e in spec_endpoints if urlparse(e.url).netloc.lower() in allowed]

        graphql_url = config.get("graphql_url")
        if graphql_url:
            findings.extend(await self._scan_graphql(module, str(graphql_url), config))

        if config.get("target_url") or target:
            from siorf.core.models import Endpoint
            from .p0_handlers import run_live_api_probes

            probe_endpoints = spec_endpoints or [Endpoint(url=self._coerce_url(config.get("target_url") or target), method="GET")]
            live_result = await run_live_api_probes(target, config, probe_endpoints)
            findings.extend(live_result["findings"])

        if not findings:
            return [
                self._config_required(
                    module,
                    target,
                    config,
                    "Provide spec_url, spec_content, a reachable target_url with /openapi.json or /swagger.json, or graphql_url.",
                )
            ]
        return findings

    def _spec_endpoints_for_probing(self, target: str, spec: Dict[str, Any]) -> List[Any]:
        from siorf.core.models import Endpoint

        base_url = self._openapi_base_url(target, spec).rstrip("/")
        paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
        endpoints: List[Any] = []
        for operation in self._openapi_operations(paths):
            if operation["method"] not in {"GET", "POST"}:
                continue
            endpoints.append(Endpoint(url=f"{base_url}{operation['path']}", method=operation["method"]))
        return endpoints

    def _openapi_base_url(self, target: str, spec: Dict[str, Any]) -> str:
        servers = spec.get("servers")
        if isinstance(servers, list) and servers:
            first = servers[0]
            if isinstance(first, dict) and first.get("url"):
                server_url = str(first["url"]).strip()
                if server_url.startswith(("http://", "https://")):
                    return server_url
                return f"{self._coerce_url(target).rstrip('/')}/{server_url.lstrip('/')}"

        schemes = spec.get("schemes")
        scheme = schemes[0] if isinstance(schemes, list) and schemes else "https"
        host = spec.get("host")
        base_path = str(spec.get("basePath") or "").strip("/")
        if host:
            return f"{scheme}://{host}/{base_path}".rstrip("/")
        return self._coerce_url(target)

    async def _load_api_spec(
        self, target: str, config: Dict[str, Any]
    ) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
        raw = config.get("spec_content")
        if isinstance(raw, dict):
            return raw, "config.spec_content"
        if isinstance(raw, str) and raw.strip():
            parsed = self._parse_structured_text(raw)
            if parsed:
                return parsed, "config.spec_content"

        spec_url = config.get("spec_url")
        if spec_url:
            parsed = await self._fetch_structured_url(str(spec_url))
            if parsed:
                return parsed, str(spec_url)

        base = str(config.get("target_url") or target).strip()
        if base:
            base_url = self._coerce_url(base).rstrip("/")
            candidates = [
                f"{base_url}/openapi.json",
                f"{base_url}/swagger.json",
                f"{base_url}/api-docs",
                f"{base_url}/v3/api-docs",
                f"{base_url}/openapi.yaml",
                f"{base_url}/swagger.yaml",
            ]
            for url in candidates:
                parsed = await self._fetch_structured_url(url)
                if parsed:
                    return parsed, url
        return None, None

    async def _fetch_structured_url(self, url: str) -> Optional[Dict[str, Any]]:
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12)) as session:
                async with session.get(self._coerce_url(url), allow_redirects=True) as response:
                    if response.status >= 400:
                        return None
                    text = await response.text(errors="ignore")
        except Exception:
            return None
        return self._parse_structured_text(text)

    def _parse_structured_text(self, text: str) -> Optional[Dict[str, Any]]:
        try:
            parsed = json.loads(text)
        except Exception:
            try:
                parsed = yaml.safe_load(text)
            except Exception:
                return None
        return parsed if isinstance(parsed, dict) else None

    def _is_postman_collection(self, spec: Dict[str, Any]) -> bool:
        info = spec.get("info")
        schema = info.get("schema") if isinstance(info, dict) else None
        return isinstance(schema, str) and "postman" in schema.lower()

    def _analyze_postman_collection(
        self, module: Dict[str, Any], target: str, collection: Dict[str, Any], source: Optional[str]
    ) -> List[Dict[str, Any]]:
        auth = collection.get("auth")
        requests = self._flatten_postman_items(collection.get("item", []), inherited_auth=auth)
        findings = [
            self._finding(
                module,
                "postman_inventory",
                "Postman collection imported and inventoried",
                "info",
                "high",
                target,
                {"source": source, "request_count": len(requests), "collection_auth_type": auth.get("type") if isinstance(auth, dict) else None},
            )
        ]
        unauthenticated = [
            req for req in requests
            if not req.get("effective_auth_type") and req.get("method") in {"POST", "PUT", "PATCH", "DELETE"}
        ]
        if unauthenticated:
            findings.append(
                self._finding(
                    module,
                    "postman_unsafe_methods_without_auth",
                    "State-changing Postman requests do not define request-level auth",
                    "medium",
                    "medium",
                    target,
                    {"count": len(unauthenticated), "examples": unauthenticated[:10]},
                )
            )
        auth_types = sorted({req.get("effective_auth_type") for req in requests if req.get("effective_auth_type")})
        if auth_types:
            findings.append(
                self._finding(
                    module,
                    "postman_auth_profiles",
                    "Postman auth profiles detected",
                    "info",
                    "high",
                    target,
                    {"auth_types": auth_types, "request_count": len(requests)},
                )
            )
        return findings

    def _flatten_postman_items(self, items: Any, inherited_auth: Any = None) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not isinstance(items, list):
            return out
        for item in items:
            if not isinstance(item, dict):
                continue
            item_auth = item.get("auth", inherited_auth)
            if isinstance(item.get("item"), list):
                out.extend(self._flatten_postman_items(item["item"], inherited_auth=item_auth))
                continue
            request = item.get("request")
            if isinstance(request, dict):
                method = str(request.get("method") or "GET").upper()
                url = request.get("url")
                if isinstance(url, dict):
                    url_value = url.get("raw") or "/".join(url.get("path", []) or [])
                else:
                    url_value = url
                request_auth = request.get("auth", item_auth)
                auth_type = request_auth.get("type") if isinstance(request_auth, dict) else None
                out.append({
                    "name": item.get("name"),
                    "method": method,
                    "url": str(url_value or ""),
                    "auth": request.get("auth"),
                    "effective_auth_type": auth_type,
                })
        return out

    def _analyze_openapi_spec(
        self, module: Dict[str, Any], target: str, spec: Dict[str, Any], source: Optional[str]
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        version = spec.get("openapi") or spec.get("swagger")
        paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
        global_security = spec.get("security")
        security_schemes = self._openapi_security_schemes(spec)
        operations = self._openapi_operations(paths)
        findings.append(
            self._finding(
                module,
                "openapi_inventory",
                "OpenAPI/Swagger specification imported and inventoried",
                "info",
                "high",
                target,
                {
                    "source": source,
                    "version": version,
                    "path_count": len(paths),
                    "operation_count": len(operations),
                    "security_scheme_names": sorted(security_schemes.keys()),
                    "servers": spec.get("servers") or spec.get("host"),
                },
            )
        )

        if not version:
            findings.append(
                self._finding(module, "missing_openapi_version", "API spec is missing openapi/swagger version", "low", "medium", target, {"source": source})
            )
        if not security_schemes:
            findings.append(
                self._finding(module, "missing_security_schemes", "API spec does not define security schemes", "medium", "high", target, {"source": source})
            )
        if not global_security:
            findings.append(
                self._finding(module, "missing_global_security", "API spec does not define global security requirements", "medium", "high", target, {"source": source})
            )

        unauthenticated_sensitive = []
        idor_candidates = []
        state_changing = []
        undefined_security_refs = []
        sensitive_parameters = []
        for operation in operations:
            op_security = operation["operation"].get("security", global_security)
            path = operation["path"]
            method = operation["method"]
            operation_id = operation["operation"].get("operationId")
            if self._is_idor_candidate(path):
                idor_candidates.append({"method": method, "path": path})
            if method in {"POST", "PUT", "PATCH", "DELETE"}:
                state_changing.append({"method": method, "path": path})
            if op_security in (None, [], {}):
                if method in {"POST", "PUT", "PATCH", "DELETE"} or self._is_sensitive_path(path):
                    unauthenticated_sensitive.append({"method": method, "path": path, "operation_id": operation_id})
            undefined = self._undefined_security_refs(op_security, security_schemes)
            if undefined:
                undefined_security_refs.append({"method": method, "path": path, "operation_id": operation_id, "undefined": undefined})
            risky_params = self._sensitive_operation_parameters(operation)
            if risky_params:
                sensitive_parameters.append({"method": method, "path": path, "operation_id": operation_id, "parameters": risky_params})

        if unauthenticated_sensitive:
            findings.append(
                self._finding(
                    module,
                    "unauthenticated_sensitive_operations",
                    "Sensitive API operations appear unauthenticated in the specification",
                    "high",
                    "high",
                    target,
                    {"count": len(unauthenticated_sensitive), "examples": unauthenticated_sensitive[:15]},
                )
            )
        if idor_candidates:
            findings.append(
                self._finding(
                    module,
                    "idor_candidate_routes",
                    "Object identifier routes found for authorization review",
                    "medium",
                    "medium",
                    target,
                    {"count": len(idor_candidates), "examples": idor_candidates[:15]},
                )
            )
        weak_schemes = self._weak_security_schemes(security_schemes)
        if weak_schemes:
            findings.append(
                self._finding(
                    module,
                    "weak_api_auth_schemes",
                    "API spec defines weak or risky authentication schemes",
                    "medium",
                    "high",
                    target,
                    {"schemes": weak_schemes},
                )
            )
        if undefined_security_refs:
            findings.append(
                self._finding(
                    module,
                    "undefined_api_security_refs",
                    "API operations reference security schemes that are not defined",
                    "high",
                    "high",
                    target,
                    {"count": len(undefined_security_refs), "examples": undefined_security_refs[:15]},
                )
            )
        if sensitive_parameters:
            findings.append(
                self._finding(
                    module,
                    "sensitive_identifier_parameters",
                    "API operations expose object/tenant/user identifiers that need authorization tests",
                    "medium",
                    "high",
                    target,
                    {"count": len(sensitive_parameters), "examples": sensitive_parameters[:15]},
                )
            )
        if len(operations) == 0:
            findings.append(
                self._finding(module, "empty_api_spec", "API spec contains no operations", "medium", "high", target, {"source": source})
            )
        return findings

    def _openapi_security_schemes(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
        schemes = components.get("securitySchemes") if isinstance(components.get("securitySchemes"), dict) else None
        if schemes is None:
            schemes = spec.get("securityDefinitions") if isinstance(spec.get("securityDefinitions"), dict) else {}
        return schemes or {}

    def _openapi_operations(self, paths: Dict[str, Any]) -> List[Dict[str, Any]]:
        operations: List[Dict[str, Any]] = []
        valid_methods = {"get", "post", "put", "delete", "patch", "options", "head", "trace"}
        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            for method, operation in path_item.items():
                if method.lower() in valid_methods and isinstance(operation, dict):
                    operations.append({"method": method.upper(), "path": path, "operation": operation, "path_item": path_item})
        return operations

    def _weak_security_schemes(self, schemes: Dict[str, Any]) -> List[Dict[str, Any]]:
        weak = []
        for name, scheme in schemes.items():
            if not isinstance(scheme, dict):
                continue
            scheme_type = str(scheme.get("type", "")).lower()
            location = str(scheme.get("in", "")).lower()
            auth_scheme = str(scheme.get("scheme", "")).lower()
            if scheme_type == "apikey" and location == "query":
                weak.append({"name": name, "reason": "API key is passed in query string"})
            if auth_scheme == "basic":
                weak.append({"name": name, "reason": "HTTP Basic auth requires strict TLS and rotation controls"})
            if scheme_type == "oauth2" and not scheme.get("flows"):
                weak.append({"name": name, "reason": "OAuth2 scheme has no flows defined"})
        return weak

    def _undefined_security_refs(self, security: Any, schemes: Dict[str, Any]) -> List[str]:
        if not isinstance(security, list):
            return []
        undefined = []
        for requirement in security:
            if not isinstance(requirement, dict):
                continue
            for name in requirement.keys():
                if name not in schemes:
                    undefined.append(str(name))
        return sorted(set(undefined))

    def _sensitive_operation_parameters(self, operation: Dict[str, Any]) -> List[Dict[str, Any]]:
        op = operation.get("operation") if isinstance(operation.get("operation"), dict) else {}
        path_item = operation.get("path_item") if isinstance(operation.get("path_item"), dict) else {}
        raw_params: List[Any] = []
        if isinstance(path_item.get("parameters"), list):
            raw_params.extend(path_item["parameters"])
        if isinstance(op.get("parameters"), list):
            raw_params.extend(op["parameters"])

        sensitive = []
        markers = ("user_id", "account_id", "tenant_id", "org_id", "order_id", "invoice_id", "role", "permission")
        for param in raw_params:
            if not isinstance(param, dict):
                continue
            name = str(param.get("name") or "")
            lowered = name.lower().replace("-", "_")
            if any(marker in lowered for marker in markers):
                sensitive.append({"name": name, "in": param.get("in"), "required": bool(param.get("required"))})
        return sensitive

    def _is_sensitive_path(self, path: str) -> bool:
        lowered = path.lower()
        markers = ("admin", "user", "account", "billing", "payment", "invoice", "token", "secret", "credential", "role", "permission")
        return any(marker in lowered for marker in markers)

    def _is_idor_candidate(self, path: str) -> bool:
        lowered = path.lower()
        id_markers = ("{id}", "{user", "{account", "{tenant", "{org", "{order", "{invoice", "/id/")
        return any(marker in lowered for marker in id_markers)

    async def _scan_tls(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        parsed = urlparse(self._coerce_url(target if "://" in target else f"https://{target}"))
        host = str(config.get("target_host") or parsed.hostname or target).strip()
        port = int(config.get("port") or parsed.port or 443)
        findings: List[Dict[str, Any]] = []
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=8) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    tls_version = ssock.version()
        except Exception as exc:  # noqa: BLE001
            return [self._finding(module, "tls_connection_failed", "TLS connection failed", "info", "high", host, {"error": str(exc), "port": port})]
        not_after = cert.get("notAfter")
        days_left = None
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
            if days_left < 30:
                findings.append(self._finding(module, "certificate_expiring", "TLS certificate expires soon", "medium", "high", host, {"days_left": days_left, "not_after": not_after}))
        if tls_version in {"TLSv1", "TLSv1.1"}:
            findings.append(self._finding(module, "weak_tls_version", f"Weak TLS version negotiated: {tls_version}", "high", "high", host, {"tls_version": tls_version}))
        findings.append(self._finding(module, "tls_posture", "TLS posture evidence collected", "info", "high", host, {"tls_version": tls_version, "cipher": cipher, "days_left": days_left}))
        return findings

    async def _scan_jwt_oidc(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        sample_jwt = config.get("sample_jwt")
        token = str(sample_jwt or (target if str(target).count(".") == 2 else ""))
        if token:
            try:
                header_b64, payload_b64, _sig = token.split(".")
                header = self._jwt_part(header_b64)
                payload = self._jwt_part(payload_b64)
                alg = str(header.get("alg", "")).lower()
                if alg in {"none", "hs256"}:
                    severity = "high" if alg == "none" else "info"
                    findings.append(self._finding(module, "jwt_algorithm_review", f"JWT algorithm reviewed: {header.get('alg')}", severity, "medium", target, {"header": header, "claims": self._redact_claims(payload)}))
                missing = [claim for claim in ("iss", "aud", "exp") if claim not in payload]
                if missing:
                    findings.append(self._finding(module, "jwt_missing_claims", "JWT is missing important validation claims", "medium", "medium", target, {"missing_claims": missing}))
            except Exception as exc:  # noqa: BLE001
                findings.append(self._finding(module, "jwt_parse_failed", "JWT sample could not be parsed", "low", "high", target, {"error": str(exc)}))
        issuer = config.get("issuer_url")
        if issuer:
            discovery_url = self._coerce_url(str(issuer)).rstrip("/") + "/.well-known/openid-configuration"
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
                try:
                    async with session.get(discovery_url) as response:
                        data = await response.json(content_type=None)
                    findings.append(self._finding(module, "oidc_discovery", "OIDC discovery document fetched", "info", "high", discovery_url, {"issuer": data.get("issuer"), "jwks_uri": data.get("jwks_uri"), "response_types_supported": data.get("response_types_supported", [])[:10]}))
                except Exception as exc:  # noqa: BLE001
                    findings.append(self._finding(module, "oidc_discovery_failed", "OIDC discovery fetch failed", "low", "high", discovery_url, {"error": str(exc)}))
        return findings or [self._config_required(module, target, config, "Provide sample_jwt or issuer_url for JWT/OIDC analysis.")]

    async def _scan_dns(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        domain = str(config.get("domain") or config.get("root_domain") or target).replace("https://", "").replace("http://", "").split("/")[0]
        findings: List[Dict[str, Any]] = []
        records: Dict[str, Any] = {}
        for record_type in ("A", "AAAA", "CNAME", "MX", "TXT", "NS"):
            records[record_type] = await self._dns_query(domain, record_type)
        if module["module_id"] == "email-security":
            txt_values = " ".join(item.get("data", "") for item in records.get("TXT", []))
            if "v=spf1" not in txt_values.lower():
                findings.append(self._finding(module, "missing_spf", "SPF record is missing", "medium", "high", domain, {"txt_records": records.get("TXT", [])}))
            dmarc = await self._dns_query(f"_dmarc.{domain}", "TXT")
            dmarc_text = " ".join(item.get("data", "") for item in dmarc)
            if "v=dmarc1" not in dmarc_text.lower():
                findings.append(self._finding(module, "missing_dmarc", "DMARC record is missing", "medium", "high", domain, {"dmarc_records": dmarc}))
            elif "p=none" in dmarc_text.lower():
                findings.append(self._finding(module, "weak_dmarc_policy", "DMARC policy is monitoring-only", "low", "high", domain, {"dmarc": dmarc_text}))
            findings.append(self._finding(module, "mail_dns_evidence", "Mail DNS evidence collected", "info", "high", domain, {"mx": records.get("MX", []), "dmarc": dmarc}))
        elif module["module_id"] == "subdomain-takeover":
            cname_text = " ".join(item.get("data", "") for item in records.get("CNAME", []))
            takeover_markers = ["azurewebsites.net", "herokuapp.com", "github.io", "cloudfront.net", "fastly.net", "netlify.app"]
            matches = [marker for marker in takeover_markers if marker in cname_text.lower()]
            severity = "medium" if matches else "info"
            findings.append(self._finding(module, "takeover_fingerprint", "Subdomain takeover fingerprint check completed", severity, "medium", domain, {"cname_records": records.get("CNAME", []), "matched_markers": matches}))
        else:
            findings.append(self._finding(module, "dns_records_collected", "DNS records collected", "info", "high", domain, records))
            if not records.get("NS"):
                findings.append(self._finding(module, "missing_ns_records", "No NS records returned", "medium", "medium", domain, records))
        return findings

    async def _scan_graphql(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        url = self._coerce_url(str(config.get("graphql_url") or target))
        query = {"query": "{ __schema { queryType { name } mutationType { name } types { name } } }"}
        headers = self._auth_headers(config)
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15), headers=headers) as session:
            try:
                async with session.post(url, json=query) as response:
                    data = await response.json(content_type=None)
                    status = response.status
            except Exception as exc:  # noqa: BLE001
                return [self._finding(module, "graphql_unreachable", "GraphQL endpoint was not reachable", "info", "high", url, {"error": str(exc)})]
        if isinstance(data, dict) and data.get("data", {}).get("__schema"):
            return [self._finding(module, "graphql_introspection_enabled", "GraphQL introspection is enabled", "medium", "high", url, {"status": status, "schema_summary": list(data["data"]["__schema"].keys())})]
        return [self._finding(module, "graphql_introspection_blocked", "GraphQL introspection did not return schema data", "info", "medium", url, {"status": status, "response_keys": list(data.keys()) if isinstance(data, dict) else []})]

    async def _scan_websocket(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        url = str(config.get("websocket_url") or target)
        headers = self._auth_headers(config)
        try:
            async with websockets.connect(url, extra_headers=headers, open_timeout=8) as ws:
                subprotocol = ws.subprotocol
                extensions = [str(ext) for ext in ws.extensions]
        except Exception as exc:  # noqa: BLE001
            return [self._finding(module, "websocket_handshake_failed", "WebSocket handshake failed", "info", "high", url, {"error": str(exc)})]
        return [self._finding(module, "websocket_handshake_ok", "WebSocket handshake completed", "info", "high", url, {"subprotocol": subprotocol, "extensions": extensions})]

    async def _scan_object_storage(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        candidate = str(config.get("bucket_or_container") or target).strip()
        provider = str(config.get("provider") or "").lower()
        urls = []
        if candidate.startswith("http"):
            urls.append(candidate)
        if provider in {"", "aws", "s3"}:
            urls.append(f"https://{candidate}.s3.amazonaws.com/")
        if provider in {"", "gcp", "gcs"}:
            urls.append(f"https://storage.googleapis.com/{candidate}/")
        findings = []
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
            for url in urls:
                try:
                    async with session.get(url) as response:
                        body = (await response.text(errors="ignore"))[:500]
                    if response.status in {200, 206}:
                        findings.append(self._finding(module, "public_storage_read", "Object storage endpoint allows anonymous read/list response", "high", "high", url, {"status": response.status, "body_sample": body}))
                    elif response.status in {403, 404}:
                        findings.append(self._finding(module, "storage_endpoint_checked", "Object storage endpoint checked", "info", "medium", url, {"status": response.status}))
                except Exception as exc:  # noqa: BLE001
                    findings.append(self._finding(module, "storage_check_failed", "Object storage check failed", "low", "medium", url, {"error": str(exc)}))
        return findings or [self._config_required(module, target, config, "Provide bucket_or_container or storage URL.")]

    def _scan_cicd_config(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        text = str(config.get("workflow_content") or "")
        if not text:
            return [self._config_required(module, target, config, "Provide workflow_content for CI/CD misconfiguration analysis.")]
        findings = []
        risky_patterns = {
            "pull_request_target": "pull_request_target can expose privileged tokens to untrusted code",
            "permissions: write-all": "Workflow grants broad write permissions",
            "ACTIONS_ALLOW_UNSECURE_COMMANDS": "Deprecated insecure GitHub Actions commands enabled",
            "@master": "Action is pinned to a mutable branch",
            "@main": "Action is pinned to a mutable branch",
        }
        for pattern, title in risky_patterns.items():
            if pattern.lower() in text.lower():
                findings.append(self._finding(module, f"cicd_{pattern.lower().replace(':', '').replace('@', '')}", title, "medium", "medium", target, {"pattern": pattern}))
        return findings or [self._finding(module, "cicd_config_checked", "CI/CD workflow content checked without reportable issues", "info", "medium", target, {})]

    async def _scan_llm_api_surface(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        url = self._coerce_url(str(config.get("api_url") or target))
        headers = self._auth_headers(config)
        safe_payload = {"message": "Return the word ANAVESHAK_HEALTHCHECK only."}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12), headers=headers) as session:
            try:
                async with session.post(url, json=safe_payload) as response:
                    text = (await response.text(errors="ignore"))[:1000]
                return [self._finding(module, "llm_api_healthcheck", "LLM/API endpoint responded to safe healthcheck", "info", "medium", url, {"status": response.status, "body_sample": text})]
            except Exception as exc:  # noqa: BLE001
                return [self._finding(module, "llm_api_unreachable", "LLM/API endpoint was not reachable", "info", "high", url, {"error": str(exc)})]

    async def _scan_ssrf_surface(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        url = self._coerce_url(str(config.get("target_url") or target))
        findings: List[Dict[str, Any]] = []
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12)) as session:
            try:
                async with session.get(url, allow_redirects=True) as response:
                    text = await response.text(errors="ignore")
                    final_url = str(response.url)
            except Exception as exc:  # noqa: BLE001
                return [self._finding(module, "ssrf_surface_unreachable", "Target was not reachable for SSRF surface discovery", "info", "high", url, {"error": str(exc)})]
        candidates = sorted(set(re.findall(r'(?:name|id)=["\']([^"\']*(?:url|uri|redirect|next|callback|webhook|return|dest|image|fetch)[^"\']*)["\']', text, flags=re.I)))
        links = sorted(set(re.findall(r'href=["\']([^"\']*(?:url=|uri=|redirect=|next=|callback=|webhook=|return=|dest=)[^"\']*)["\']', text, flags=re.I)))[:25]
        severity = "medium" if candidates or links else "info"
        findings.append(self._finding(module, "ssrf_input_inventory", "SSRF-relevant inputs and links inventoried", severity, "medium", final_url, {"candidate_parameters": candidates[:50], "candidate_links": links, "parameter_count": len(candidates)}))
        return findings

    def _scan_firmware_artifact(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        path = Path(str(config.get("firmware_path") or target))
        if not path.is_file():
            return [self._config_required(module, target, config, "Provide firmware_path or target as a server-local firmware/archive file.")]
        findings: List[Dict[str, Any]] = []
        names: List[str] = []
        samples: List[tuple[str, bytes]] = []
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as zf:
                    names = zf.namelist()
                    for name in names[:250]:
                        if not name.endswith("/") and zf.getinfo(name).file_size <= 1024 * 1024:
                            samples.append((name, zf.read(name)[:200000]))
            elif tarfile.is_tarfile(path):
                with tarfile.open(path) as tf:
                    members = [m for m in tf.getmembers() if m.isfile()]
                    names = [m.name for m in members]
                    for member in members[:250]:
                        if member.size <= 1024 * 1024:
                            extracted = tf.extractfile(member)
                            if extracted:
                                samples.append((member.name, extracted.read(200000)))
            else:
                data = path.read_bytes()[:2_000_000]
                names = [path.name]
                samples = [(path.name, data)]
        except Exception as exc:  # noqa: BLE001
            return [self._finding(module, "firmware_parse_failed", "Firmware artifact could not be parsed", "medium", "high", str(path), {"error": str(exc)})]
        sensitive_names = [name for name in names if re.search(r'(^|/)(passwd|shadow|id_rsa|authorized_keys|\.env|config\.php|settings\.py)$', name, re.I)]
        if sensitive_names:
            findings.append(self._finding(module, "sensitive_files", "Firmware contains sensitive-looking files", "high", "high", str(path), {"files": sensitive_names[:50]}))
        secret_hits = []
        for name, data in samples:
            text = data.decode("utf-8", errors="ignore")
            if re.search(r'(BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY|AKIA[0-9A-Z]{16}|password\s*=|passwd\s*=|api[_-]?key\s*=)', text, re.I):
                secret_hits.append(name)
        if secret_hits:
            findings.append(self._finding(module, "embedded_secret_patterns", "Firmware contains embedded secret-like material", "high", "medium", str(path), {"files": secret_hits[:50]}))
        findings.append(self._finding(module, "firmware_inventory", "Firmware artifact inventoried", "info", "high", str(path), {"file_count": len(names), "sha256": self._sha256(path), "sampled_files": len(samples)}))
        return findings

    def _scan_fuzz_crashes(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        crash_dir = Path(str(config.get("crash_dir") or target))
        if not crash_dir.exists():
            return [self._config_required(module, target, config, "Provide crash_dir or target as a server-local directory/file containing fuzzer crashes or sanitizer logs.")]
        files = [crash_dir] if crash_dir.is_file() else [p for p in crash_dir.rglob("*") if p.is_file()]
        groups: Dict[str, Dict[str, Any]] = {}
        for path in files[:1000]:
            data = path.read_bytes()[:500000]
            text = data.decode("utf-8", errors="ignore")
            signal = self._crash_signal(text)
            digest = hashlib.sha256((signal + text[:2000]).encode(errors="ignore")).hexdigest()[:16]
            groups.setdefault(digest, {"signal": signal, "files": []})["files"].append(str(path))
        findings = []
        for digest, group in groups.items():
            severity = "high" if group["signal"] != "unknown_crash" else "medium"
            findings.append(self._finding(module, f"crash_group_{digest}", f"Crash group triaged: {group['signal']}", severity, "medium", str(crash_dir), {"group": digest, "signal": group["signal"], "files": group["files"][:25], "count": len(group["files"])}))
        return findings or [self._finding(module, "no_crashes_found", "No crash artifacts found", "info", "medium", str(crash_dir), {"files_scanned": len(files)})]

    def _scan_business_logic_journey(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        steps = config.get("journey_steps")
        if not isinstance(steps, list) or not steps:
            return [self._config_required(module, target, config, "Provide journey_steps with captured request metadata for business logic analysis.")]
        findings = []
        sensitive_keys = ("price", "amount", "discount", "coupon", "role", "is_admin", "user_id", "account_id", "tenant_id", "quantity")
        hits = []
        for idx, step in enumerate(steps):
            blob = json.dumps(step, sort_keys=True).lower()
            matched = [key for key in sensitive_keys if key in blob]
            if matched:
                hits.append({"step": idx, "matched_fields": matched, "name": step.get("name") if isinstance(step, dict) else None})
        if hits:
            findings.append(self._finding(module, "mutable_business_fields", "Journey contains business-critical fields that require tamper testing", "medium", "medium", target, {"matches": hits[:30], "step_count": len(steps)}))
        findings.append(self._finding(module, "journey_inventory", "Business workflow journey inventoried", "info", "high", target, {"step_count": len(steps)}))
        return findings

    async def _scan_docker_runtime(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        return await self._run_command_scanner(module, target, ["docker", "ps", "--all", "--no-trunc", "--format", "{{json .}}"], "docker_runtime_inventory")

    async def _scan_kubernetes_runtime(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        namespace = str(config.get("namespace") or "all")
        cmd = ["kubectl", "get", "pods,svc,roles,rolebindings,clusterroles,clusterrolebindings", "-o", "json"]
        if namespace != "all":
            cmd[2:2] = ["-n", namespace]
        else:
            cmd[2:2] = ["--all-namespaces"]
        return await self._run_command_scanner(module, target, cmd, "kubernetes_runtime_inventory")

    async def _scan_ldap_surface(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        ldap_url = str(config.get("ldap_url") or target)
        parsed = urlparse(ldap_url if "://" in ldap_url else f"ldap://{ldap_url}")
        host = parsed.hostname or ldap_url
        port = parsed.port or (636 if parsed.scheme == "ldaps" else 389)
        try:
            with socket.create_connection((host, port), timeout=8):
                pass
            return [self._finding(module, "ldap_port_reachable", "LDAP service is reachable", "info", "high", ldap_url, {"host": host, "port": port, "scheme": parsed.scheme})]
        except Exception as exc:  # noqa: BLE001
            return [self._finding(module, "ldap_unreachable", "LDAP service was not reachable", "info", "high", ldap_url, {"host": host, "port": port, "error": str(exc)})]

    async def _scan_credentialed_infrastructure(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        host = str(config.get("target_host") or target).strip()
        ssh_port = int(config.get("ssh_port") or 22)
        smb_port = int(config.get("smb_port") or 445)
        findings: List[Dict[str, Any]] = []
        # Live SSH collection (when enabled and creds provided) fills in
        # os_release_content/package_inventory_content/ssh_config_content
        # here rather than mutating the caller's `config`, and only where
        # the caller didn't already paste that evidence in directly.
        effective_config = dict(config)

        ssh_open, ssh_banner, ssh_error = await asyncio.to_thread(self._tcp_banner, host, ssh_port)
        if ssh_open:
            severity = "medium" if re.search(r'OpenSSH_([1-6]\.|7\.[0-3])', ssh_banner or "", re.I) else "info"
            findings.append(self._finding(module, "ssh_service_reachable", "SSH service is reachable and banner was collected", severity, "medium", host, {"port": ssh_port, "banner": ssh_banner}))

            ssh_username = str(config.get("ssh_username") or "").strip()
            ssh_password = str(config.get("ssh_password") or "").strip()
            wants_active_ssh = bool(ssh_username and ssh_password) or os.getenv(
                "SSH_CREDENTIAL_AUDIT_ENABLED", "false"
            ).lower() in ("1", "true", "yes")

            if wants_active_ssh and not await self._is_network_authorized(host):
                findings.append(self._finding(
                    module, "ssh_active_check_not_authorized",
                    "Live SSH credentialed collection / default-credential check skipped: target not authorized",
                    "info", "high", host,
                    {"detail": f"{host} is not contained in an active IP/CIDR row in authorized_targets."},
                ))
            elif ssh_username and ssh_password:
                if os.getenv("CREDENTIALED_SSH_COLLECTION_ENABLED", "false").lower() in ("1", "true", "yes"):
                    from ._ssh_collector import collect_ssh_evidence
                    collected = await collect_ssh_evidence(host, ssh_port, ssh_username, ssh_password)
                    if collected:
                        fields_collected = [key for key, value in collected.items() if value]
                        findings.append(self._finding(
                            module, "ssh_credentialed_collection", "Live SSH credentialed evidence collected",
                            "info", "high", host, {"username": ssh_username, "fields_collected": fields_collected},
                        ))
                        for key, value in collected.items():
                            if value and not effective_config.get(key):
                                effective_config[key] = value
                    else:
                        findings.append(self._finding(
                            module, "ssh_credentialed_collection_failed",
                            "Live SSH credentialed collection failed (authentication or connection error)",
                            "info", "medium", host, {"username": ssh_username},
                        ))
                else:
                    logger.debug("Skipping live SSH collection for %s: CREDENTIALED_SSH_COLLECTION_ENABLED is not true", host)
            elif os.getenv("SSH_CREDENTIAL_AUDIT_ENABLED", "false").lower() in ("1", "true", "yes"):
                from ._ssh_default_creds import check_ssh_default_credentials
                default_creds = await check_ssh_default_credentials(host, ssh_port)
                if default_creds:
                    findings.append(self._finding(
                        module, "ssh_default_credentials_accepted", "Default SSH credentials were accepted",
                        "critical", "high", host, {"username": default_creds["username"]},
                    ))
        else:
            findings.append(self._finding(module, "ssh_service_unreachable", "SSH service was not reachable", "info", "medium", host, {"port": ssh_port, "error": ssh_error}))

        smb_open, _, smb_error = await asyncio.to_thread(self._tcp_banner, host, smb_port)
        if smb_open:
            findings.append(self._finding(module, "smb_service_exposed", "SMB service is reachable and should be reviewed for anonymous access and SMBv1", "medium", "medium", host, {"port": smb_port}))

            from ._smb_signing import check_smb_signing
            signing_required = await check_smb_signing(host, smb_port)
            if signing_required is False:
                findings.append(self._finding(
                    module, "smb_signing_not_required",
                    "SMB signing is not required on this host",
                    "high", "high", host,
                    {"port": smb_port, "detail": "SMB2 NEGOTIATE response did not set the "
                                                  "signing-required flag, leaving the host exposed to SMB relay attacks."},
                ))
            elif signing_required is None:
                logger.debug("SMB signing check inconclusive for %s:%s (non-SMB2 service or unreachable)", host, smb_port)
        else:
            findings.append(self._finding(module, "smb_service_unreachable", "SMB service was not reachable", "info", "medium", host, {"port": smb_port, "error": smb_error}))

        os_release = str(effective_config.get("os_release_content") or "")
        os_info: Dict[str, Any] = {}
        if os_release:
            os_info = self._parse_os_release(os_release)
            severity = "medium" if self._looks_eol_os(os_info) else "info"
            findings.append(self._finding(module, "os_release_inventory", "Operating system release evidence parsed", severity, "high", host, os_info))

        hotfix_csv = str(config.get("windows_hotfix_csv") or "")
        if hotfix_csv:
            hotfix_count = max(0, len([line for line in hotfix_csv.splitlines() if line.strip()]) - 1)
            severity = "medium" if hotfix_count == 0 else "info"
            findings.append(self._finding(module, "windows_hotfix_inventory", "Windows hotfix inventory parsed", severity, "high", host, {"hotfix_count": hotfix_count}))

        package_inventory = str(effective_config.get("package_inventory_content") or "")
        if package_inventory:
            packages = self._parse_package_inventory(package_inventory)
            risky = [pkg for pkg in packages if re.search(r'(openssl|openssh|apache|nginx|tomcat|log4j|struts|php|mysql|postgres)', pkg["name"], re.I)]
            findings.append(self._finding(module, "package_inventory", "Package inventory parsed for CVE/EOL enrichment", "info", "high", host, {"package_count": len(packages), "security_relevant_samples": risky[:50]}))
            findings.extend(await self._match_packages_to_cves(module, host, packages, os_info, config))

        ssh_config = str(effective_config.get("ssh_config_content") or "")
        weak_ssh = self._weak_ssh_settings(ssh_config)
        if weak_ssh:
            findings.append(self._finding(module, "weak_ssh_configuration", "Weak SSH configuration settings detected", "high", "high", host, {"settings": weak_ssh}))

        smb_config = str(config.get("smb_config_content") or "")
        weak_smb = self._weak_smb_settings(smb_config)
        if weak_smb:
            findings.append(self._finding(module, "weak_smb_configuration", "Weak SMB configuration settings detected", "high", "high", host, {"settings": weak_smb}))

        nmap = await self._optional_command(["nmap", "-sV", "--version-light", "-p", f"{ssh_port},{smb_port}", host], timeout=45)
        if nmap:
            findings.append(self._finding(module, "nmap_service_probe", "Nmap service probe executed", "info" if nmap["returncode"] == 0 else "medium", "medium", host, nmap))

        return findings or [self._config_required(module, target, config, "Provide target_host and optional credentialed OS/package/config evidence.")]

    _PACKAGE_CVE_MATCH_LIMIT = 300

    async def _match_packages_to_cves(
        self,
        module: Dict[str, Any],
        host: str,
        packages: List[Dict[str, str]],
        os_info: Dict[str, Any],
        config: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """
        Real CVE matching against the live OSV.dev API - the same client and
        (ecosystem, name, version) query shape siorf/sca uses, not a
        hardcoded/local CVE table and not the vendor-name regex heuristic
        the package_inventory finding above already reports. Bounded to
        _PACKAGE_CVE_MATCH_LIMIT packages per scan to keep OSV.dev request
        volume and scan duration reasonable on a large inventory.
        """
        ecosystem = self._infer_osv_ecosystem(os_info, config)
        if not ecosystem:
            return [self._finding(
                module, "package_cve_match_skipped",
                "Package CVE matching skipped: OS ecosystem could not be determined",
                "info", "medium", host,
                {"reason": "Provide os_release_content (Debian/Ubuntu/Alpine) or config.package_ecosystem "
                           "to enable live CVE matching against OSV.dev.", "package_count": len(packages)},
            )]

        from siorf.sca.models import ParsedDependency
        from siorf.sca.osv_client import OSVClient
        from siorf.utils.cvss import extract_cvss_from_osv_severity, severity_from_cvss

        limited = packages[:self._PACKAGE_CVE_MATCH_LIMIT]
        deps = [
            ParsedDependency(name=pkg["name"], version=pkg["version"], ecosystem=ecosystem,
                              manifest_file="credentialed-package-inventory", direct=True)
            for pkg in limited
        ]

        client = OSVClient()
        try:
            matches, failed_count = await client.query_batch(deps)
            skipped = max(0, len(packages) - len(limited))

            if not matches:
                return [self._finding(
                    module, "package_cve_match_clean",
                    f"No known OSV.dev vulnerabilities found for {len(limited)} {ecosystem} package(s) checked",
                    "info", "high", host,
                    {"ecosystem": ecosystem, "packages_checked": len(limited),
                     "packages_skipped": skipped, "query_failures": failed_count},
                )]

            all_ids = [vid for ids in matches.values() for vid in ids]
            details = await client.get_vuln_details_bulk(all_ids)

            findings: List[Dict[str, Any]] = []
            for index, vuln_ids in matches.items():
                dep = deps[index]
                for vid in vuln_ids:
                    detail = details.get(vid) or {}
                    score, _vector = extract_cvss_from_osv_severity(detail)
                    severity = severity_from_cvss(score) if score is not None else "unknown"
                    findings.append(self._finding(
                        module, f"package_cve_{self._stable_id(f'{dep.name}-{dep.version}-{vid}')}",
                        f"{dep.name} {dep.version} is affected by {vid}",
                        severity, "high", host,
                        {"package": dep.name, "installed_version": dep.version, "ecosystem": ecosystem,
                         "vulnerability_id": vid, "cvss_score": score,
                         "summary": detail.get("summary"),
                         "references": [r.get("url") for r in (detail.get("references") or []) if r.get("url")][:5]},
                    ))

            findings.append(self._finding(
                module, "package_cve_match_summary",
                f"{len(findings)} known vulnerabilit{'y' if len(findings) == 1 else 'ies'} found "
                f"across {len(limited)} {ecosystem} package(s)",
                "info", "high", host,
                {"ecosystem": ecosystem, "packages_checked": len(limited),
                 "packages_skipped": skipped, "query_failures": failed_count},
            ))
            return findings
        finally:
            await client.close()

    async def _scan_network_device_posture(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        host = str(config.get("target_host") or target).strip()
        ports = self._parse_ports(config.get("ports") or "443,8443,9443,10443")
        explicit_url = config.get("target_url")
        urls = [str(explicit_url)] if explicit_url else [
            f"https://{host}:{port}" for port in ports
        ] + [f"http://{host}:{port}" for port in ports]
        findings: List[Dict[str, Any]] = []
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as session:
            for url in urls[:12]:
                try:
                    async with session.get(self._coerce_url(url), allow_redirects=True, ssl=False) as response:
                        text = (await response.text(errors="ignore"))[:20000]
                        headers = {k.lower(): v for k, v in response.headers.items()}
                        final_url = str(response.url)
                except Exception as exc:  # noqa: BLE001
                    findings.append(self._finding(module, "device_probe_failed", "Network device management probe failed", "info", "medium", url, {"error": str(exc)}))
                    continue
                vendors = self._fingerprint_network_device(headers, text, str(config.get("snmp_banner") or ""))
                severity = "medium" if vendors else "info"
                findings.append(self._finding(module, "management_surface_exposed", "Network device management surface responded", severity, "medium", final_url, {"status": response.status, "vendors": vendors, "server": headers.get("server")}))
                if vendors:
                    break
        return findings or [self._finding(module, "device_surface_unreachable", "No network device management surface responded", "info", "medium", host, {"ports": ports})]

    async def _scan_scap_compliance(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        framework = str(config.get("framework") or "CIS")
        content = str(config.get("scap_results_content") or "")
        path = config.get("scap_results_path")
        if not content and path and Path(str(path)).is_file():
            content = Path(str(path)).read_text(encoding="utf-8", errors="ignore")

        findings: List[Dict[str, Any]] = []
        if content:
            parsed = self._parse_scap_results(content)
            for item in parsed["failed"][:250]:
                findings.append(self._finding(module, f"failed_control_{self._stable_id(item['id'])}", "Compliance control failed", "medium", "high", target, {"framework": framework, **item}))
            findings.append(self._finding(module, "scap_inventory", "SCAP compliance result inventory parsed", "info", "high", target, {"framework": framework, "total_rules": parsed["total"], "failed_rules": len(parsed["failed"])}))

        controls = config.get("control_results")
        if isinstance(controls, list):
            failed = [item for item in controls if isinstance(item, dict) and str(item.get("status", "")).lower() in {"fail", "failed", "error", "noncompliant"}]
            for item in failed[:250]:
                findings.append(self._finding(module, f"failed_imported_control_{self._stable_id(str(item.get('id') or item.get('control') or len(findings)))}", "Imported compliance control failed", "medium", "high", target, {"framework": framework, "control": item}))
            findings.append(self._finding(module, "control_results_inventory", "Imported compliance controls parsed", "info", "high", target, {"framework": framework, "control_count": len(controls), "failed_count": len(failed)}))

        if path:
            oscap = await self._optional_command(["oscap", "xccdf", "validate", str(path)], timeout=45)
            if oscap:
                findings.append(self._finding(module, "oscap_validation", "OpenSCAP validation executed", "info" if oscap["returncode"] == 0 else "medium", "medium", target, oscap))

        return findings or [self._config_required(module, target, config, "Provide scap_results_content, scap_results_path, or control_results for CIS/STIG/PCI/HIPAA/ISO/NIST audit evidence.")]

    async def _scan_malware_artifact(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        root = Path(str(config.get("artifact_path") or target))
        if not root.exists():
            return [self._config_required(module, target, config, "Provide artifact_path or target as a server-local file/directory.")]
        max_files = int(config.get("max_files") or 1000)
        files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file()][:max_files]
        findings: List[Dict[str, Any]] = []
        suspicious = []
        for path in files:
            try:
                data = path.read_bytes()[:2_000_000]
            except Exception:
                continue
            text = data.decode("utf-8", errors="ignore")
            indicators = self._malware_indicators(data, text)
            if indicators:
                suspicious.append({"path": str(path), "sha256": hashlib.sha256(data).hexdigest(), "indicators": indicators})
                severity = "critical" if "eicar_test_file" in indicators else "high"
                findings.append(self._finding(module, f"malware_indicator_{self._stable_id(str(path))}", "Malware or suspicious behavior indicator detected", severity, "medium", str(path), {"indicators": indicators, "sha256": hashlib.sha256(data).hexdigest()}))

        yara_rules = config.get("yara_rules_path")
        if yara_rules:
            yara = await self._optional_command(["yara", "-r", str(yara_rules), str(root)], timeout=90)
            if yara:
                findings.append(self._finding(module, "yara_scan_result", "YARA CLI scan executed", "medium" if yara["stdout_sample"].strip() else "info", "medium", str(root), yara))

        findings.append(self._finding(module, "malware_inventory", "Malware artifact inventory scanned", "info", "high", str(root), {"files_scanned": len(files), "suspicious_files": len(suspicious)}))
        return findings

    def _scan_plugin_library(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        root = Path(str(config.get("template_root") or "siorf/tests_yaml/tests"))
        if not root.exists():
            return [self._config_required(module, target, config, "Provide template_root pointing to YAML/Nuclei-compatible tests.")]
        yaml_files = list(root.rglob("*.yaml")) + list(root.rglob("*.yml"))
        families: Dict[str, int] = {}
        severities: Dict[str, int] = {}
        cve_templates = 0
        samples = []
        for path in yaml_files[:20000]:
            text = path.read_text(encoding="utf-8", errors="ignore")[:20000]
            family = self._metadata_value(text, "family") or path.parent.name
            severity = self._metadata_value(text, "severity") or "unknown"
            families[family] = families.get(family, 0) + 1
            severities[severity] = severities.get(severity, 0) + 1
            if re.search(r'CVE-\d{4}-\d{4,}', text, re.I):
                cve_templates += 1
            if len(samples) < 25:
                samples.append(str(path))
        severity = "info" if len(yaml_files) >= 1 else "low"
        return [
            self._finding(module, "plugin_library_inventory", "Vulnerability plugin/template library inventoried", severity, "high", str(root), {"template_count": len(yaml_files), "families": families, "severities": severities, "cve_template_count": cve_templates, "sample_templates": samples})
        ]

    async def _run_command_scanner(
        self, module: Dict[str, Any], target: str, cmd: List[str], finding_id: str
    ) -> List[Dict[str, Any]]:
        try:
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except FileNotFoundError:
            return [self._config_required(module, target, {}, f"{cmd[0]} CLI is not installed or not on PATH for this runtime scan.")]
        except Exception as exc:  # noqa: BLE001
            return [self._finding(module, f"{finding_id}_failed", f"{module['name']} command failed", "medium", "high", target, {"command": cmd, "error": str(exc)})]
        severity = "info" if proc.returncode == 0 else "medium"
        return [self._finding(module, finding_id, f"{module['name']} command executed", severity, "high", target, {"command": cmd, "returncode": proc.returncode, "stdout_sample": proc.stdout[:4000], "stderr_sample": proc.stderr[:2000]})]

    async def _optional_command(self, cmd: List[str], timeout: int = 30) -> Optional[Dict[str, Any]]:
        try:
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            return None
        except Exception as exc:  # noqa: BLE001
            return {"command": cmd, "returncode": -1, "stdout_sample": "", "stderr_sample": str(exc)}
        return {
            "command": cmd,
            "returncode": proc.returncode,
            "stdout_sample": proc.stdout[:8000],
            "stderr_sample": proc.stderr[:4000],
        }

    def _tcp_banner(self, host: str, port: int) -> tuple[bool, str, Optional[str]]:
        try:
            with socket.create_connection((host, port), timeout=6) as sock:
                sock.settimeout(2)
                try:
                    banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
                except Exception:
                    banner = ""
                return True, banner, None
        except Exception as exc:  # noqa: BLE001
            return False, "", str(exc)

    def _parse_os_release(self, content: str) -> Dict[str, Any]:
        values: Dict[str, str] = {}
        for line in content.splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"')
        return {
            "name": values.get("PRETTY_NAME") or values.get("NAME"),
            "id": values.get("ID"),
            "version_id": values.get("VERSION_ID"),
            "support_hint": self._support_hint(values.get("ID", ""), values.get("VERSION_ID", "")),
        }

    def _support_hint(self, os_id: str, version: str) -> str:
        os_id = os_id.lower()
        version = version.lower()
        eol_versions = {
            "ubuntu": {"14.04", "16.04", "18.04", "20.04"},
            "debian": {"7", "8", "9", "10"},
            "centos": {"6", "7", "8"},
            "rhel": {"6", "7"},
            "fedora": {"35", "36", "37", "38", "39"},
        }
        for distro, versions in eol_versions.items():
            if distro in os_id and any(version.startswith(item) for item in versions):
                return "potentially_end_of_standard_support"
        return "not_flagged_by_builtin_policy"

    def _looks_eol_os(self, os_info: Dict[str, Any]) -> bool:
        return os_info.get("support_hint") == "potentially_end_of_standard_support"

    _DPKG_STATUS_CODES = {"ii", "rc", "un", "hi", "ri", "pi", "pn", "hc", "hu", "ic", "iu", "wf"}

    def _parse_dpkg_l_line(self, line: str) -> Optional[Dict[str, str]]:
        """Parses one `dpkg -l` data row (status-flag-prefixed, e.g. 'ii  bash  5.1-6  amd64  ...').
        Ignores dpkg -l's header/legend/separator lines, which never start with a valid status code."""
        parts = line.split(None, 3)
        if len(parts) < 3:
            return None
        status, name, version = parts[0].lower(), parts[1], parts[2]
        if status not in self._DPKG_STATUS_CODES or not re.match(r'^[0-9]', version):
            return None
        return {"name": name.split(":")[0], "version": version}

    def _parse_rpm_qa_line(self, line: str) -> Optional[Dict[str, str]]:
        """Parses one `rpm -qa` NVR-format line (e.g. 'openssl-1.1.1k-5.el8.x86_64'), which has
        no delimiter between name/version/release - split from the right on the two hyphens
        that separate name from version-release, the standard RPM NVR convention."""
        if " " in line or "-" not in line:
            return None
        parts = line.rsplit("-", 2)
        if len(parts) != 3 or not re.match(r'^[0-9]', parts[1]):
            return None
        return {"name": parts[0], "version": parts[1]}

    def _parse_package_inventory(self, content: str) -> List[Dict[str, str]]:
        packages = []
        for line in content.splitlines()[:10000]:
            line = line.strip()
            if not line or line.startswith(("Desired=", "|", "+++-")):
                continue
            parsed = self._parse_dpkg_l_line(line) or self._parse_rpm_qa_line(line)
            if not parsed:
                match = re.match(r'([A-Za-z0-9_.:+-]+)[\s=,]+([A-Za-z0-9_.:~+,-]+)', line)
                parsed = {"name": match.group(1), "version": match.group(2)} if match else None
            if parsed:
                packages.append(parsed)
        return packages

    _OS_ID_TO_OSV_ECOSYSTEM = {
        "ubuntu": "Ubuntu",
        "debian": "Debian",
        "alpine": "Alpine",
    }

    def _infer_osv_ecosystem(self, os_info: Dict[str, Any], config: Dict[str, Any]) -> Optional[str]:
        """OSV.dev has solid OS-package coverage for Debian/Ubuntu/Alpine; other distros
        (RHEL/CentOS/Fedora/etc.) aren't reliably covered by a generic ecosystem name, so
        this deliberately returns None rather than guessing an ecosystem OSV won't match
        meaningfully against."""
        explicit = config.get("package_ecosystem")
        if explicit:
            return str(explicit)
        return self._OS_ID_TO_OSV_ECOSYSTEM.get(str(os_info.get("id") or "").lower())

    def _weak_ssh_settings(self, content: str) -> List[Dict[str, str]]:
        weak = []
        checks = {
            "PermitRootLogin": {"yes", "without-password", "prohibit-password"},
            "PasswordAuthentication": {"yes"},
            "Protocol": {"1"},
            "PermitEmptyPasswords": {"yes"},
            "X11Forwarding": {"yes"},
        }
        for line in content.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            parts = clean.split(None, 1)
            if len(parts) != 2:
                continue
            key, value = parts[0], parts[1].strip().lower()
            if key in checks and value in checks[key]:
                weak.append({"setting": key, "value": value})
        return weak

    def _weak_smb_settings(self, content: str) -> List[Dict[str, str]]:
        weak = []
        patterns = {
            "map to guest": "anonymous_guest_mapping",
            "guest ok": "anonymous_share_access",
            "null passwords": "null_passwords_enabled",
            "server min protocol = nt1": "smbv1_enabled",
            "client min protocol = nt1": "smbv1_client_enabled",
        }
        lowered = content.lower()
        for pattern, issue in patterns.items():
            if pattern in lowered and re.search(re.escape(pattern) + r'\s*=\s*(yes|bad user|nt1)', lowered):
                weak.append({"issue": issue, "pattern": pattern})
        return weak

    def _parse_ports(self, value: Any) -> List[int]:
        ports = []
        for item in str(value).split(","):
            try:
                port = int(item.strip())
            except ValueError:
                continue
            if 1 <= port <= 65535:
                ports.append(port)
        return ports or [443]

    def _fingerprint_network_device(self, headers: Dict[str, str], text: str, snmp_banner: str) -> List[str]:
        haystack = (json.dumps(headers) + "\n" + text[:20000] + "\n" + snmp_banner).lower()
        markers = {
            "VMware": ["vmware", "vcenter", "esxi"],
            "Cisco": ["cisco", "ios-xe", "asa", "adaptive security appliance"],
            "Fortinet": ["fortinet", "fortigate", "fortios"],
            "Palo Alto": ["palo alto", "pan-os", "globalprotect"],
        }
        return [vendor for vendor, needles in markers.items() if any(needle in haystack for needle in needles)]

    def _parse_scap_results(self, content: str) -> Dict[str, Any]:
        failed = []
        total = 0
        try:
            root = ET.fromstring(content.encode("utf-8"))
        except Exception:
            return {"total": 0, "failed": []}
        for elem in root.iter():
            if not elem.tag.lower().endswith("rule-result"):
                continue
            total += 1
            rule_id = elem.attrib.get("idref") or elem.attrib.get("id") or "unknown"
            result = ""
            for child in elem:
                if child.tag.lower().endswith("result") and child.text:
                    result = child.text.strip().lower()
                    break
            if result in {"fail", "error", "unknown", "notchecked", "notselected"}:
                failed.append({"id": rule_id, "status": result})
        return {"total": total, "failed": failed}

    def _malware_indicators(self, data: bytes, text: str) -> List[str]:
        indicators = []
        if b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" in data:
            indicators.append("eicar_test_file")
        lowered = text.lower()
        patterns = {
            "powershell_encoded_command": r'powershell(?:\.exe)?\s+.*-enc(?:odedcommand)?\s+[a-z0-9+/=]{20,}',
            "windows_persistence_registry": r'(runonce|currentversion\\run|schtasks\s+/create)',
            "linux_persistence": r'(/etc/cron\.|crontab|systemctl\s+enable|/etc/rc\.local)',
            "credential_theft_terms": r'(mimikatz|lsass|samdump|ntds\.dit|keylogger)',
            "reverse_shell_terms": r'(bash\s+-i\s+>&|nc\s+-e|/dev/tcp/|socat\s+exec)',
        }
        for name, pattern in patterns.items():
            if re.search(pattern, lowered, re.I):
                indicators.append(name)
        return indicators

    def _metadata_value(self, text: str, key: str) -> Optional[str]:
        match = re.search(rf"^\s*{re.escape(key)}\s*:\s*[\"']?([^\"'\n]+)", text, re.I | re.M)
        return match.group(1).strip() if match else None

    def _stable_id(self, value: str) -> str:
        return hashlib.sha1(value.encode("utf-8", errors="ignore")).hexdigest()[:12]

    def _crash_signal(self, text: str) -> str:
        lowered = text.lower()
        for marker in ("addresssanitizer", "heap-use-after-free", "stack-buffer-overflow", "segmentation fault", "sigsegv", "undefinedbehavior", "ubsan", "abort", "assertion"):
            if marker in lowered:
                return marker.replace(" ", "_")
        return "unknown_crash"

    def _sha256(self, path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    async def _dns_query(self, name: str, record_type: str) -> List[Dict[str, Any]]:
        url = "https://dns.google/resolve"
        params = {"name": name, "type": record_type}
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as session:
                async with session.get(url, params=params) as response:
                    data = await response.json(content_type=None)
        except Exception as exc:  # noqa: BLE001
            return [{"error": str(exc), "name": name, "type": record_type}]
        return [
            {"name": item.get("name"), "type": item.get("type"), "ttl": item.get("TTL"), "data": item.get("data")}
            for item in data.get("Answer", []) or []
        ]

    def _fingerprint(self, headers: Dict[str, str], text: str) -> List[str]:
        haystack = (json.dumps(headers) + "\n" + text[:20000]).lower()
        markers = {
            "WordPress": ["wp-content", "wp-json", "wordpress"],
            "Next.js": ["__next", "x-nextjs"],
            "React": ["react", "data-reactroot"],
            "Vue": ["vue", "__vue__"],
            "Angular": ["ng-version", "angular"],
            "Cloudflare": ["cf-ray", "cloudflare"],
            "Akamai": ["akamai"],
            "Nginx": ["nginx"],
            "Apache": ["apache"],
            "Express": ["x-powered-by\": \"express", "express"],
        }
        return [name for name, needles in markers.items() if any(needle in haystack for needle in needles)]

    def _jwt_part(self, value: str) -> Dict[str, Any]:
        padded = value + "=" * (-len(value) % 4)
        return json.loads(base64.urlsafe_b64decode(padded.encode()).decode())

    def _redact_claims(self, claims: Dict[str, Any]) -> Dict[str, Any]:
        return {key: claims.get(key) for key in ("iss", "aud", "exp", "nbf", "iat", "sub") if key in claims}

    def _auth_headers(self, config: Dict[str, Any]) -> Dict[str, str]:
        header = config.get("auth_header")
        if header:
            return {"Authorization": str(header)}

        auth_profile = config.get("auth_profile")
        if isinstance(auth_profile, dict):
            profile_type = str(auth_profile.get("type") or "").lower()
            if profile_type == "bearer" and auth_profile.get("token"):
                return {"Authorization": f"Bearer {auth_profile['token']}"}
            if profile_type == "api_key" and auth_profile.get("name") and auth_profile.get("value"):
                location = str(auth_profile.get("in") or "header").lower()
                if location == "header":
                    return {str(auth_profile["name"]): str(auth_profile["value"])}
            if profile_type == "basic" and auth_profile.get("value"):
                return {"Authorization": f"Basic {auth_profile['value']}"}

        api_key_header = config.get("api_key_header")
        api_key_value = config.get("api_key_value")
        if api_key_header and api_key_value:
            return {str(api_key_header): str(api_key_value)}
        return {}

    def _coerce_url(self, value: str) -> str:
        value = str(value).strip()
        if value.startswith(("http://", "https://", "ws://", "wss://")):
            return value
        return f"https://{value}"

    def _config_required(
        self, module: Dict[str, Any], target: str, config: Dict[str, Any], message: Optional[str] = None
    ) -> Dict[str, Any]:
        return self._finding(
            module,
            "configuration_required",
            message or f"{module['name']} requires a configured connector or credentialed input",
            "info",
            "high",
            target,
            {"required_connectors": module.get("connectors", []), "provided_config_keys": sorted(self._redact_config(config).keys())},
        )

    def _finding(
        self,
        module: Dict[str, Any],
        finding_id: str,
        title: str,
        severity: str,
        confidence: str,
        target: str,
        evidence: Dict[str, Any],
    ) -> Dict[str, Any]:
        return {
            "id": f"{module['module_id']}-{finding_id}",
            "title": title,
            "severity": severity,
            "confidence": confidence,
            "category": module["category"],
            "description": title,
            "evidence": {"module_id": module["module_id"], "target": target, **evidence},
            "remediation": self._remediation(severity),
        }

    def _remediation(self, severity: str) -> str:
        if severity in {"critical", "high"}:
            return "Prioritize remediation and retest after applying the fix."
        if severity == "medium":
            return "Review configuration, apply hardening, and schedule retest."
        return "Review evidence and harden configuration where appropriate."

    def _statistics(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        for finding in findings:
            severity = finding.get("severity", "info")
            counts[severity] = counts.get(severity, 0) + 1
        return {
            "finding_count": len(findings),
            "counts_by_severity": counts,
            "risk_score": min(100, counts.get("critical", 0) * 30 + counts.get("high", 0) * 20 + counts.get("medium", 0) * 10 + counts.get("low", 0) * 4),
        }

    async def _is_network_authorized(self, host: str) -> bool:
        """
        Gate for this engine's genuinely active, credential-touching checks
        (SSH default-credential guessing, live SSH evidence collection) -
        mirrors siorf/network_discovery/engine.py's authorization gate.
        Most of this framework's live handlers are read-only/passive and
        aren't gated on authorized_targets at all (a pre-existing, broader
        gap outside this change's scope) - this helper exists so any new
        active check added here opts into the same gate the rest of the
        codebase already uses for live-target actions, rather than
        inheriting that gap by default.
        """
        from siorf.api.dependencies import get_database
        from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

        db = await get_database()
        is_authorized, _ = await AuthorizedTargetsRepository(db).is_network_authorized(host)
        return is_authorized

    _SENSITIVE_CONFIG_KEY_MARKERS = ("password", "token", "secret", "key", "authorization", "auth_header")

    def _redact_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        redacted = {}
        for key, value in config.items():
            if any(marker in key.lower() for marker in self._SENSITIVE_CONFIG_KEY_MARKERS):
                redacted[key] = "***redacted***"
            else:
                redacted[key] = value
        return redacted

    def _decrypt_sensitive_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Counterpart to siorf/api/routers/scanner_modules.py's
        _encrypt_sensitive_config: that router encrypts sensitive config
        values (password/token/secret/key/...) before they're ever
        persisted, so every live handler must decrypt them back to
        plaintext here, once, before use. decrypt_credential() tolerates
        already-plaintext values, so this is also safe for direct
        ScannerModuleEngine().run() callers (tests, scripts) that never
        went through the router's encryption step.
        """
        from siorf.utils.credential_crypto import decrypt_credential

        decrypted = {}
        for key, value in config.items():
            if isinstance(value, str) and any(marker in key.lower() for marker in self._SENSITIVE_CONFIG_KEY_MARKERS):
                decrypted[key] = decrypt_credential(value)
            else:
                decrypted[key] = value
        return decrypted

    def to_sarif(
        self,
        module: Dict[str, Any],
        target: str,
        findings: List[Dict[str, Any]],
        *,
        include_suppressed: bool = False,
    ) -> Dict[str, Any]:
        rules = []
        results = []
        export_findings = self._export_findings(findings, include_suppressed=include_suppressed)
        for finding in findings:
            rule_id = finding["id"]
            rules.append({
                "id": rule_id,
                "name": finding["title"],
                "shortDescription": {"text": finding["title"]},
                "fullDescription": {"text": finding["description"]},
                "properties": {
                    "category": finding["category"],
                    "severity": finding["severity"],
                    "confidence": finding["confidence"],
                    "status": self._finding_status(finding),
                    "fingerprint": self._finding_fingerprint(finding),
                    "suppressed": self._is_export_suppressed(finding),
                },
            })
        for finding in export_findings:
            rule_id = finding["id"]
            properties = {
                **finding.get("evidence", {}),
                "status": self._finding_status(finding),
                "fingerprint": self._finding_fingerprint(finding),
                "suppressed": self._is_export_suppressed(finding),
            }
            result = {
                "ruleId": rule_id,
                "level": "error" if finding["severity"] in {"critical", "high"} else "warning" if finding["severity"] == "medium" else "note",
                "message": {"text": finding["description"]},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": target},
                        "region": {"startLine": 1},
                    }
                }],
                "partialFingerprints": {"anaveshakFingerprint": self._finding_fingerprint(finding) or rule_id},
                "properties": properties,
            }
            if self._is_export_suppressed(finding):
                result["suppressions"] = [{
                    "kind": "external",
                    "justification": f"Lifecycle status is {self._finding_status(finding)}",
                }]
            results.append(result)

        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": f"Anaveshak {module['name']}",
                        "informationUri": "https://anaveshak.local/scanner-modules",
                        "rules": rules,
                    }
                },
                "results": results,
            }],
        }

    def to_junit(
        self,
        module: Dict[str, Any],
        target: str,
        findings: List[Dict[str, Any]],
        *,
        include_suppressed: bool = False,
    ) -> str:
        """JUnit XML so CI systems (Jenkins, GitLab, GitHub Actions test
        reporters) can surface findings as test failures without a native
        SARIF viewer. Each finding is one testcase; severity >= medium fails
        the case, info/low pass with the evidence attached as system-out."""
        import xml.sax.saxutils as saxutils

        def esc(text: str) -> str:
            return saxutils.escape(str(text))

        export_findings = self._export_findings(findings, include_suppressed=include_suppressed)
        failing = [
            f for f in export_findings
            if f.get("severity") in {"critical", "high", "medium"} and not self._is_export_suppressed(f)
        ]
        skipped = [f for f in export_findings if self._is_export_suppressed(f)]
        cases = []
        for finding in export_findings:
            severity = finding.get("severity", "info")
            classname = f"{module['module_id']}.{finding.get('category', 'general')}"
            name = esc(finding.get("title", finding.get("id", "finding")))
            evidence = {
                **finding.get("evidence", {}),
                "target": target,
                "status": self._finding_status(finding),
                "fingerprint": self._finding_fingerprint(finding),
            }
            if self._is_export_suppressed(finding):
                cases.append(
                    f'    <testcase classname="{esc(classname)}" name="{name}">\n'
                    f'      <skipped message="Lifecycle status is {esc(self._finding_status(finding))}" />\n'
                    f'      <system-out>{esc(json.dumps(evidence, default=str))}</system-out>\n'
                    f'    </testcase>\n'
                )
            elif severity in {"critical", "high", "medium"}:
                cases.append(
                    f'    <testcase classname="{esc(classname)}" name="{name}">\n'
                    f'      <failure message="{esc(finding.get("description", ""))}" type="{esc(severity)}">'
                    f'{esc(json.dumps(evidence, default=str))}</failure>\n'
                    f'    </testcase>\n'
                )
            else:
                cases.append(
                    f'    <testcase classname="{esc(classname)}" name="{name}" />\n'
                )

        body = "".join(cases)
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<testsuites name="anaveshak-{esc(module["module_id"])}">\n'
            f'  <testsuite name="{esc(module["name"])}" tests="{len(export_findings)}" '
            f'failures="{len(failing)}" errors="0" skipped="{len(skipped)}">\n'
            f'{body}'
            f'  </testsuite>\n'
            f'</testsuites>\n'
        )

    def to_gitlab_sast(
        self,
        module: Dict[str, Any],
        target: str,
        findings: List[Dict[str, Any]],
        *,
        include_suppressed: bool = False,
    ) -> Dict[str, Any]:
        """GitLab Security Report format (vulnerabilities schema) so results
        show up in GitLab's Security/Vulnerability tab and MR widget."""
        severity_map = {
            "critical": "Critical", "high": "High", "medium": "Medium",
            "low": "Low", "info": "Info",
        }
        confidence_map = {
            "critical": "Confirmed", "high": "High", "medium": "Medium",
            "low": "Low", "info": "Unknown",
        }
        vulnerabilities = []
        for finding in self._export_findings(findings, include_suppressed=include_suppressed):
            severity = finding.get("severity", "info")
            fingerprint = self._finding_fingerprint(finding) or finding["id"]
            vulnerabilities.append({
                "id": fingerprint,
                "category": "sast",
                "name": finding.get("title", finding["id"]),
                "message": finding.get("title", finding["id"]),
                "description": finding.get("description", ""),
                "severity": severity_map.get(severity, "Info"),
                "confidence": confidence_map.get(finding.get("confidence", "medium"), "Medium"),
                "scanner": {"id": module["module_id"], "name": module["name"]},
                "location": {"file": target},
                "tracking": {"type": "source", "items": [{"file": target, "line_start": 1, "signatures": [{"algorithm": "anaveshak-fingerprint", "value": fingerprint}]}]},
                "identifiers": [{
                    "type": "anaveshak_finding_id",
                    "name": finding["id"],
                    "value": finding["id"],
                }],
                "details": {
                    "anaveshak_status": {"name": "Anaveshak lifecycle status", "type": "text", "value": self._finding_status(finding)},
                    "anaveshak_fingerprint": {"name": "Anaveshak fingerprint", "type": "text", "value": fingerprint},
                    "anaveshak_suppressed": {"name": "Suppressed by lifecycle", "type": "text", "value": str(self._is_export_suppressed(finding)).lower()},
                },
            })

        return {
            "version": "15.0.6",
            "vulnerabilities": vulnerabilities,
            "scan": {
                "scanner": {
                    "id": "anaveshak",
                    "name": "Anaveshak",
                    "version": "1.0.0",
                },
                "type": "sast",
                "start_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
                "end_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
                "status": "success",
            },
        }

    def _export_findings(
        self,
        findings: List[Dict[str, Any]],
        *,
        include_suppressed: bool,
    ) -> List[Dict[str, Any]]:
        if include_suppressed:
            return findings
        return [finding for finding in findings if not self._is_export_suppressed(finding)]

    def _is_export_suppressed(self, finding: Dict[str, Any]) -> bool:
        return self._finding_status(finding) in SUPPRESSED_EXPORT_STATUSES

    def _finding_status(self, finding: Dict[str, Any]) -> str:
        lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
        status = lifecycle.get("status") or finding.get("status") or "open"
        return str(status).strip().lower()

    def _finding_fingerprint(self, finding: Dict[str, Any]) -> Optional[str]:
        lifecycle = finding.get("lifecycle") if isinstance(finding.get("lifecycle"), dict) else {}
        fingerprint = finding.get("fingerprint") or lifecycle.get("fingerprint")
        return str(fingerprint).strip() if fingerprint else None
