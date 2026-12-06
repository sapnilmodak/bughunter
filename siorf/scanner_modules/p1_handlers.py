"""Real P1 scanner-module handlers.

Each handler wires a catalog module_id to an existing, real engine.
Findings are normalized to the scanner-module finding shape, so the
API/DB/UI layers use one production workflow.

Mirrors the pattern established in p0_handlers.py: upload-based modules
read a zip file from a filesystem path (target, or config.source_archive/
config.manifest_path), matching run_semantic_sast's convention - target
is a server-local path to an existing .zip archive, not a URL.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional

from siorf.utils.logger import Logger

ProgressCallback = Optional[Callable[[str, float], Awaitable[None]]]

logger = Logger.get_logger(__name__)


def _statistics(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for finding in findings:
        severity = finding.get("severity", "info")
        counts[severity] = counts.get(severity, 0) + 1
    return {
        "finding_count": len(findings),
        "counts_by_severity": counts,
        "risk_score": min(
            100,
            counts.get("critical", 0) * 30
            + counts.get("high", 0) * 20
            + counts.get("medium", 0) * 10
            + counts.get("low", 0) * 4,
        ),
    }


async def _progress(callback: ProgressCallback, stage: str, pct: float) -> None:
    if callback:
        await callback(stage, pct)


def _require_zip_path(target: str, config: Dict[str, Any], config_key: str, module_id: str) -> Path:
    archive_path = config.get(config_key) or target
    path = Path(archive_path)
    if not path.is_file() or path.suffix.lower() != ".zip":
        raise ValueError(
            f"{module_id} requires target (or config.{config_key}) to be a path to an "
            "existing .zip archive on the server, not a URL"
        )
    return path


async def run_dependency_reachability(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Run SCAEngine against an uploaded archive and score import reachability.

    Parses dependency manifests, queries OSV.dev for CVEs, then maps each
    vulnerable package against a Python/JS/TS import graph built from the
    same archive. Findings include a reachability status of reachable,
    unknown, or not_imported when the graph was built.
    """
    from siorf.sca.engine import SCAEngine
    from siorf.intel.feed_manager import FeedIntelStore

    await _progress(progress_callback, "scan-manifests", 0.1)
    path = _require_zip_path(target, config, "source_archive", "dependency-reachability")
    zip_bytes = path.read_bytes()

    engine = SCAEngine(config={})
    result = await engine.scan_upload(zip_bytes, path.name, progress_callback=None)

    await _progress(progress_callback, "map-imports", 0.5)

    reachability_supported = bool(result.get("reachability_supported"))
    intel_store = FeedIntelStore()
    findings: List[Dict[str, Any]] = []
    for f in result["findings"]:
        ids = [f["vulnerability_id"], *f.get("aliases", [])]
        try:
            intel_records = intel_store.lookup_many(ids)
        except Exception:  # noqa: BLE001
            intel_records = []
        kev = any(record.get("kev") for record in intel_records)
        reachability = f.get("reachability") or {}

        findings.append({
            "id": f"dependency-reachability-{f['vulnerability_id']}-{f['package']}",
            "title": f"{f['vulnerability_id']} in {f['package']} {f['installed_version'] or ''}".strip(),
            "severity": f["severity"],
            "confidence": "high" if kev else "medium",
            "category": "SCA",
            "description": f["summary"] or f["details"] or f"{f['vulnerability_id']} affects {f['package']}",
            "evidence": {
                "module_id": "dependency-reachability",
                "package": f["package"],
                "ecosystem": f["ecosystem"],
                "installed_version": f["installed_version"],
                "fixed_version": f["fixed_version"],
                "manifest_file": f["manifest_file"],
                "cvss_score": f["cvss_score"],
                "aliases": f.get("aliases", []),
                "known_exploited": kev,
                "references": f.get("references", []),
                "reachability": reachability,
            },
            "remediation": (
                f"Upgrade {f['package']} to {f['fixed_version']}." if f.get("fixed_version")
                else f"Review {f['package']} for a fixed version or mitigating controls."
            ),
        })

    await _progress(progress_callback, "score-reachability", 0.85)

    if not findings:
        findings.append({
            "id": "dependency-reachability-no-cves",
            "title": "No known-vulnerable dependencies found",
            "severity": "info",
            "confidence": "medium",
            "category": "SCA",
            "description": f"Scanned {result['dependencies_scanned']} dependencies across "
            f"{len(result['manifests_parsed'])} manifest(s); no matching OSV.dev advisories found.",
            "evidence": {"module_id": "dependency-reachability", "manifests_parsed": result["manifests_parsed"]},
            "remediation": "No action required.",
        })
    elif not reachability_supported:
        findings.append({
            "id": "dependency-reachability-scope-note",
            "title": "Reachability analysis not available",
            "severity": "info",
            "confidence": "high",
            "category": "SCA",
            "description": "This module reports CVE matches from manifest parsing only. No "
            "Python/JS/TS source was found to build an import graph, so findings are not "
            "filtered by whether the vulnerable package is imported by application code.",
            "evidence": {"module_id": "dependency-reachability"},
            "remediation": "Include application source alongside manifests for import-graph reachability scoring.",
        })

    await _progress(progress_callback, "export-policy", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "manifests_parsed": result["manifests_parsed"],
            "manifests_skipped": result["manifests_skipped"],
            "dependencies_scanned": result["dependencies_scanned"],
            "dependencies_vulnerable": result["dependencies_vulnerable"],
            "ecosystem_breakdown": result["ecosystem_breakdown"],
            "reachability_supported": reachability_supported,
            "import_graph": result.get("import_graph") or {},
        },
    }


async def run_secret_validator(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Run SecretsScanEngine against an uploaded repo zip; optional live validate."""
    import zipfile
    from io import BytesIO

    from siorf.secrets_scan.engine import SecretsScanEngine
    from siorf.secrets_scan.rules import ALL_REGEX_RULES
    from siorf.secret_probe.validator import (
        is_live_validation_enabled,
        live_validate_secret,
        resolve_live_provider,
    )

    def _extract_secret_at(zf: zipfile.ZipFile, file_path: str, line_no: int, rule_id: str) -> Optional[str]:
        """Ephemerally re-read a finding line to recover the matched secret for live checks."""
        if line_no <= 0:
            return None
        rule = next((r for r in ALL_REGEX_RULES if r.rule_id == rule_id), None)
        if rule is None:
            return None
        try:
            raw = zf.read(file_path)
        except KeyError:
            # Zip entries may use backslashes or a single root prefix.
            candidates = [n for n in zf.namelist() if n.replace("\\", "/").endswith(file_path.replace("\\", "/"))]
            if not candidates:
                return None
            raw = zf.read(candidates[0])
        try:
            text = raw.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return None
        lines = text.splitlines()
        if line_no > len(lines):
            return None
        match = rule.pattern.search(lines[line_no - 1])
        if not match:
            return None
        return match.group(1) if match.groups() else match.group(0)

    await _progress(progress_callback, "scan-working-tree", 0.1)
    path = _require_zip_path(target, config, "source_archive", "secret-validator")
    zip_bytes = path.read_bytes()

    engine = SecretsScanEngine(config={})
    result = await engine.analyze_upload(zip_bytes, path.name, progress_callback=None)

    await _progress(progress_callback, "classify-provider", 0.5)
    provider_filter = str(config.get("provider") or "").strip().lower()
    verify_live = bool(config.get("verify_live", False))
    live_enabled = is_live_validation_enabled()
    live_validation_supported = True

    zip_handle: Optional[zipfile.ZipFile] = None
    if verify_live and live_enabled:
        try:
            zip_handle = zipfile.ZipFile(BytesIO(zip_bytes))
        except zipfile.BadZipFile:
            zip_handle = None

    findings: List[Dict[str, Any]] = []
    try:
        for f in result["findings"]:
            if provider_filter and provider_filter not in f["category"].lower() and provider_filter not in f["rule_id"].lower():
                continue
            evidence = {
                "module_id": "secret-validator",
                "file": f["file"],
                "line": f["line"],
                "rule_id": f["rule_id"],
                "category": f["category"],
                "redacted_snippet": f["redacted_snippet"],
                "source": f["source"],
                "offline_shape_validated": True,
            }
            if f.get("commit_sha"):
                evidence["commit_sha"] = f["commit_sha"]
                evidence["commit_date"] = f.get("commit_date")
                evidence["author"] = f.get("author")
            if verify_live:
                provider = resolve_live_provider(f["rule_id"])
                if not live_enabled:
                    evidence["live_validation"] = {
                        "status": "skipped_disabled",
                        "live_status": "skipped_disabled",
                        "provider": provider,
                        "offline_shape_validated": True,
                        "detail": "Set SIORF_SECRETS_LIVE_VALIDATE=true to enable live provider checks.",
                    }
                else:
                    secret_value = None
                    if zip_handle is not None:
                        secret_value = _extract_secret_at(
                            zip_handle, f["file"], int(f["line"] or 0), f["rule_id"]
                        )
                    evidence["live_validation"] = await live_validate_secret(
                        f["rule_id"],
                        secret_value=secret_value,
                    )

            findings.append({
                "id": f"secret-validator-{f['rule_id']}-{f['file']}-{f['line']}",
                "title": f["description"],
                "severity": f["severity"],
                "confidence": f["confidence"],
                "category": "Secrets",
                "description": f["description"],
                "evidence": evidence,
                "remediation": "Revoke/rotate this credential immediately and remove it from source control history.",
            })
    finally:
        if zip_handle is not None:
            zip_handle.close()

    await _progress(progress_callback, "offline-validate-shape", 0.85)
    await _progress(progress_callback, "open-revocation-task", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "files_scanned": result["files_scanned"],
            "files_skipped": result["files_skipped"],
            "git_history_scanned": result["git_history_scanned"],
            "commits_scanned": result["commits_scanned"],
            "truncated": result["truncated"],
            "live_validation_supported": live_validation_supported,
            "live_validation_enabled": live_enabled,
        },
    }


_CSPM_PROVIDER_MODE_MAP = {
    "terraform": "terraform",
    "aws": "cloudformation",
    "cloudformation": "cloudformation",
    "gcp": "terraform",
    "azure": "terraform",
    "kubernetes": "helm",
    "k8s": "helm",
    "helm": "helm",
}


async def run_cloud_posture(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Run the real CSPMEngine (offline IaC scan only - no live cloud SDK calls).

    provider (aws/gcp/azure/kubernetes/terraform/cloudformation/helm) selects
    which IaC parser to run; this is a format choice, not a live-account
    connection. offline_config_only is always enforced True - there is no
    live AWS/GCP/Azure/Kubernetes API integration.
    """
    from siorf.cspm.engine import CSPMEngine

    provider = str(config.get("provider") or "").strip().lower()
    scan_mode = _CSPM_PROVIDER_MODE_MAP.get(provider)
    if not scan_mode:
        raise ValueError(
            f"cloud-posture: unrecognized provider '{provider}'. Expected one of: "
            f"{', '.join(sorted(_CSPM_PROVIDER_MODE_MAP.keys()))}"
        )

    await _progress(progress_callback, "import-cloud-config", 0.1)
    path = _require_zip_path(target, config, "source_archive", "cloud-posture")
    zip_bytes = path.read_bytes()

    engine = CSPMEngine(config={})
    await _progress(progress_callback, "enumerate-assets", 0.35)
    if scan_mode == "terraform":
        result = await engine.scan_terraform(zip_bytes, path.name, progress_callback=None)
    elif scan_mode == "cloudformation":
        result = await engine.scan_cloudformation(zip_bytes, path.name, progress_callback=None)
    else:
        result = await engine.scan_helm(zip_bytes, path.name, progress_callback=None)

    await _progress(progress_callback, "evaluate-policies", 0.7)

    findings: List[Dict[str, Any]] = [
        {
            "id": f"cloud-posture-{f['rule_id']}-{f['resource_name']}-{f['file']}",
            "title": f["description"],
            "severity": f["severity"],
            "confidence": "medium",
            "category": "CSPM",
            "description": f["description"],
            "evidence": {
                "module_id": "cloud-posture",
                "rule_id": f["rule_id"],
                "resource_type": f["resource_type"],
                "resource_name": f["resource_name"],
                "file": f["file"],
                "path": f["path"],
                "snippet": f["snippet"],
                "scan_mode": scan_mode,
            },
            "remediation": "Review and correct the flagged resource configuration in source, then re-apply.",
        }
        for f in result["findings"]
    ]

    findings.append({
        "id": "cloud-posture-offline-scope-note",
        "title": "Offline IaC scan only - no live account enumeration",
        "severity": "info",
        "confidence": "high",
        "category": "CSPM",
        "description": "This module scans static Terraform/CloudFormation/Helm configuration files only. "
        "It does not connect to a live AWS, GCP, Azure, or Kubernetes account, so IAM/security-group/"
        "registry findings reflect what is declared in source, not live account state.",
        "evidence": {"module_id": "cloud-posture", "offline_config_only": True},
        "remediation": "Pair with a live cloud-account review for drift between declared and deployed state.",
    })

    await _progress(progress_callback, "export-compliance", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "scan_mode": scan_mode,
            "resources_scanned": result["resources_scanned"],
            "files_parsed": result["files_parsed"],
            "files_skipped": result["files_skipped"],
            "offline_config_only": True,
        },
    }


def _ip_obfuscation_variants(ip: str) -> List[str]:
    """Generate decimal/octal/IPv6-mapped obfuscation variants of a dotted
    IPv4 address, so metadata-IP probing isn't limited to the canonical
    169.254.169.254 form (some SSRF filters denylist the literal string
    but don't normalize the address before checking it)."""
    octets = [int(part) for part in ip.split(".")]
    decimal = str((octets[0] << 24) + (octets[1] << 16) + (octets[2] << 8) + octets[3])
    octal = ".".join(f"0{oct(o)[2:]}" for o in octets)
    ipv6_mapped = f"::ffff:{ip}"
    return [decimal, octal, ipv6_mapped]


async def run_ssrf_deep(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Probe URL-valued query parameters on the target for SSRF: cloud-metadata
    denylist bypass attempts (AWS IMDSv1/IMDSv2, GCP, Azure, plus IP-obfuscated
    variants of the metadata address), and an out-of-band callback probe
    correlated via the airgapped OOB collaborator. Only sends requests to the
    target itself.
    """
    import os
    import uuid
    from urllib.parse import parse_qs, urlencode, urlparse

    from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
    from siorf.attack_engine.oob_listener import oob_listener_status
    from siorf.attack_engine.interactsh_client import InteractshClient
    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "discover-url-inputs", 0.15)
    parsed = urlparse(target if "://" in target else f"https://{target}")
    query_params = parse_qs(parsed.query)
    url_param_names = [name for name, values in query_params.items() if any(v.startswith("http") for v in values)]

    if not url_param_names:
        return {
            "findings": [{
                "id": "ssrf-deep-no-url-params",
                "title": "No URL-valued query parameters found to probe",
                "severity": "info",
                "confidence": "high",
                "category": "SSRF",
                "description": "Provide a target URL containing a parameter whose value is itself a URL "
                "(e.g. ?url=https://...) so this module has a fetcher to probe.",
                "evidence": {"module_id": "ssrf-deep"},
                "remediation": "No action required.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {"url_params_found": 0},
        }

    await _progress(progress_callback, "classify-fetch-behavior", 0.35)

    aws_metadata_ip = "169.254.169.254"
    # (metadata_url, extra_headers) pairs. Azure rejects requests without
    # "Metadata: true"; IMDSv2 needs a session token fetched separately
    # (handled below, not in this static list) rather than a header here.
    metadata_targets: List[tuple] = [
        (f"http://{aws_metadata_ip}/latest/meta-data/", {}),
        (f"http://{aws_metadata_ip}/metadata/v1/", {}),
        ("http://metadata.google.internal/computeMetadata/v1/", {"Metadata-Flavor": "Google"}),
        (f"http://{aws_metadata_ip}/metadata/instance?api-version=2021-02-01", {"Metadata": "true"}),
    ]
    for obfuscated_ip in _ip_obfuscation_variants(aws_metadata_ip):
        host = f"[{obfuscated_ip}]" if "::" in obfuscated_ip else obfuscated_ip
        metadata_targets.append((f"http://{host}/latest/meta-data/", {}))

    collaborator = AirgappedCollaborator()
    # Unique per run: runs without a scan_id must not share one canary namespace.
    scan_id = str(config.get("scan_id") or f"module-{uuid.uuid4().hex}")
    listener_status = oob_listener_status()
    http_listener_running = listener_status.get("http_listener", {}).get("running", False)
    minted_tokens: List[str] = []

    # Real Interactsh registration (best-effort, additive, off unless
    # SIORF_INTERACTSH_SERVER_URL is configured). When it registers
    # successfully, its callback domain works immediately - the target just
    # needs to resolve/reach a public Interactsh server, no port-forwarding
    # or DNS delegation to THIS host required, unlike the http_path/
    # dns_label fallbacks below. Passing the same `collaborator` instance
    # means InteractshClient.poll() writes observations into the identical
    # storage the correlation pass below already reads from - no separate
    # correlation path to build.
    interactsh_client: Optional[InteractshClient] = None
    interactsh_server_url = (config.get("interactsh") or {}).get("server_url") or os.getenv("SIORF_INTERACTSH_SERVER_URL")
    if interactsh_server_url:
        candidate = InteractshClient(config={"server_url": interactsh_server_url}, collaborator=collaborator)
        try:
            if await candidate.register():
                interactsh_client = candidate
            else:
                await candidate.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Interactsh registration failed, falling back to self-hosted OOB: %s", exc)

    http_client = HTTPClient(config={})
    findings: List[Dict[str, Any]] = []
    tested = 0
    try:
        # AWS IMDSv2: fetch a session token first (PUT), then present it on
        # every subsequent AWS metadata GET. IMDSv2-only instances silently
        # 401 the bare IMDSv1-style GET above, so without this flow those
        # instances would be false negatives.
        imdsv2_token: Optional[str] = None
        try:
            token_url = f"http://{aws_metadata_ip}/latest/api/token"
            token_response = await http_client.put(
                token_url, headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"}
            )
            if token_response.status_code < 300 and token_response.body:
                imdsv2_token = token_response.body.decode("utf-8", errors="ignore").strip()
        except Exception as exc:  # noqa: BLE001
            logger.debug("SSRF IMDSv2 token fetch failed (expected off-AWS): %s", exc)
        if imdsv2_token:
            metadata_targets.append(
                (f"http://{aws_metadata_ip}/latest/meta-data/", {"X-aws-ec2-metadata-token": imdsv2_token})
            )

        for param in url_param_names:
            for metadata_url, extra_headers in metadata_targets:
                base_query = {**query_params, param: [metadata_url]}
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(base_query, doseq=True)}"
                try:
                    response = await http_client.get(test_url, headers=extra_headers or None)
                    tested += 1
                    body_sample = (response.body or b"")[:300].decode("utf-8", errors="ignore")
                    if response.status_code < 400 and any(
                        marker in body_sample.lower() for marker in ("ami-", "instance-id", "computemetadata", "iam")
                    ):
                        findings.append({
                            "id": f"ssrf-deep-metadata-{param}",
                            "title": f"Parameter '{param}' fetched cloud metadata content",
                            "severity": "critical",
                            "confidence": "high",
                            "category": "SSRF",
                            "description": f"Requesting {metadata_url} via parameter '{param}' returned cloud metadata-shaped content.",
                            "evidence": {
                                "module_id": "ssrf-deep", "parameter": param, "probe_url": metadata_url,
                                "status": response.status_code, "body_sample": body_sample,
                            },
                            "remediation": "Block server-side fetches of link-local/metadata IP ranges "
                            "(169.254.169.254, metadata.google.internal) at the network or application layer, "
                            "including decimal/octal/IPv6-mapped forms of the metadata address.",
                        })
                except Exception as exc:  # noqa: BLE001
                    logger.debug("SSRF metadata probe failed for %s: %s", test_url, exc)
                    continue

            if config.get("cloud_metadata_tests", True):
                # Priority: a registered Interactsh client (works immediately,
                # no reachability setup needed by the operator) > the self-
                # hosted HTTP listener's path form (needs oob_callback_host
                # reachable from the target) > the DNS-label fallback (needs
                # the operator's own resolver for the configured suffix).
                if interactsh_client is not None:
                    callback_url = f"http://{interactsh_client.payload_domain()}/"
                    oob_token = f"siorf-ssrf-{interactsh_client.correlation_id[:16]}"
                    collaborator.register_canary(oob_token, scan_id, "ssrf", test_url)
                else:
                    canary = collaborator.create_canary(scan_id=scan_id, family="ssrf", endpoint=test_url)
                    minted_tokens.append(canary["token"])
                    callback_host = config.get("oob_callback_host") or config.get("callback_domain")
                    if callback_host and http_listener_running:
                        callback_url = f"http://{callback_host}{canary['http_path']}"
                    else:
                        callback_url = f"http://{canary['dns_label']}/"
                    oob_token = canary["token"]
                base_query = {**query_params, param: [callback_url]}
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(base_query, doseq=True)}"
                try:
                    await http_client.get(test_url)
                    tested += 1
                    findings.append({
                        "id": f"ssrf-deep-callback-{param}",
                        "title": f"Blind SSRF callback probe sent for parameter '{param}'",
                        "severity": "info",
                        "confidence": "medium",
                        "category": "SSRF",
                        "description": f"Sent {callback_url} via parameter '{param}', bound to an "
                        f"{'Interactsh' if interactsh_client is not None else 'airgapped'} OOB canary. "
                        "This finding is auto-upgraded to high/critical if the canary is observed below.",
                        "evidence": {
                            "module_id": "ssrf-deep", "parameter": param, "callback_url": callback_url,
                            "oob_token": oob_token, "oob_confirmed": False,
                            "oob_source": "interactsh_client" if interactsh_client is not None else "airgapped_collaborator",
                        },
                        "remediation": "Correlate with collaborator logs to confirm out-of-band SSRF.",
                    })
                except Exception as exc:  # noqa: BLE001
                    logger.debug("SSRF callback probe failed: %s", exc)
    finally:
        await http_client.close()

    if interactsh_client is not None:
        # Give a genuinely vulnerable target a moment to actually issue the
        # outbound callback and let it reach the Interactsh server before
        # polling - polling immediately after sending the probes would miss
        # interactions that are still in flight. Bounded, not indefinite:
        # this module already runs inside the caller's own per-module
        # timeout, so a short fixed wait here is safe.
        await asyncio.sleep(float(config.get("interactsh_poll_delay_seconds", 5)))
        try:
            await interactsh_client.poll(family="ssrf")
        except Exception as exc:  # noqa: BLE001
            logger.debug("Interactsh poll failed: %s", exc)
        finally:
            await interactsh_client.close()

    # Correlation pass: any minted canary that was actually observed (via the
    # live listeners, an Interactsh poll, or a manual log import) upgrades
    # its finding from an info-level "probe sent" to a confirmed, high-
    # confidence result - this closes the loop that used to require a
    # manual "check your collaborator logs" step.
    for finding in findings:
        token = finding.get("evidence", {}).get("oob_token")
        if not token:
            continue
        observations = collaborator.observations_for(token)
        if observations:
            finding["severity"] = "critical"
            finding["confidence"] = "high"
            finding["title"] = finding["title"].replace("probe sent", "confirmed (OOB callback observed)")
            finding["evidence"]["oob_confirmed"] = True
            finding["evidence"]["oob_observations"] = observations[:5]

    await _progress(progress_callback, "attach-proof", 0.95)

    if not findings:
        findings.append({
            "id": "ssrf-deep-no-indicators",
            "title": "URL-valued parameters probed; no SSRF indicators observed",
            "severity": "info",
            "confidence": "medium",
            "category": "SSRF",
            "description": f"Probed {len(url_param_names)} parameter(s) against cloud metadata denylist targets with no reflected metadata content.",
            "evidence": {"module_id": "ssrf-deep", "parameters_tested": url_param_names},
            "remediation": "No action required from this pass; repeat with callback_domain for blind SSRF coverage.",
        })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "url_params_found": len(url_param_names),
            "requests_sent": tested,
            "callback_tested": bool(config.get("callback_domain")),
            "oob_scan_id": scan_id,
        },
    }


async def run_firmware_analysis(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Static-analyze an uploaded firmware/binary image via BinaryAnalysisEngine.

    Full filesystem extraction (binwalk-style unpack of a firmware container
    into constituent files, then SBOM+secrets scan of each) is not
    implemented; this runs static analysis directly against the uploaded
    image, which is accurate for ELF/PE-formatted firmware but will
    under-report for container formats (e.g. squashfs) it cannot parse.
    """
    from siorf.binary_analysis.engine import BinaryAnalysisEngine

    await _progress(progress_callback, "upload-firmware", 0.1)
    binary_path = config.get("firmware_path") or config.get("binary_path") or target
    path = Path(str(binary_path))
    if not path.is_file():
        return {
            "findings": [{
                "id": "firmware-analysis-config-required",
                "title": "Firmware Scanner requires a configured connector or credentialed input",
                "severity": "info",
                "confidence": "high",
                "category": "Firmware",
                "description": "Provide firmware_path (or target) as a path to an existing firmware/binary file on the server.",
                "evidence": {"module_id": "firmware-analysis", "required_connectors": ["binwalk adapter", "SCA engine", "secrets engine"]},
                "remediation": "Supply a firmware/binary file path to run static analysis.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "extract-filesystem", 0.3)
    engine = BinaryAnalysisEngine(config={"binary_analysis": {}})
    findings: List[Dict[str, Any]] = []
    try:
        await _progress(progress_callback, "build-sbom", 0.5)
        results = await engine.analyze_binary(str(path), analysis_type="static", original_filename=path.name)
        result = results.get("result")

        await _progress(progress_callback, "correlate-cves", 0.8)
        if result:
            for vuln in result.vulnerabilities:
                findings.append({
                    "id": f"firmware-analysis-{vuln.type}-{hex(vuln.address)}",
                    "title": f"{vuln.type} at {hex(vuln.address)}",
                    "severity": vuln.severity,
                    "confidence": "medium",
                    "category": "Firmware",
                    "description": vuln.description,
                    "evidence": {"module_id": "firmware-analysis", "address": hex(vuln.address), **vuln.evidence},
                    "remediation": "Review the flagged code path for memory-safety or logic issues.",
                })
    finally:
        await engine.cleanup()

    findings.append({
        "id": "firmware-analysis-scope-note",
        "title": "Filesystem/container extraction not performed",
        "severity": "info",
        "confidence": "high",
        "category": "Firmware",
        "description": "This module ran static binary analysis on the uploaded file directly. It does not unpack "
        "firmware containers (e.g. squashfs) into a filesystem, so embedded package CVEs, secrets, and "
        "web-panel inventory across extracted files are not covered.",
        "evidence": {"module_id": "firmware-analysis"},
        "remediation": "Pair with a dedicated binwalk-based extraction pass for full filesystem coverage.",
    })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"analysis_type": "static", "file": path.name, "filesystem_extraction_supported": False},
    }


async def run_fuzz_crash_triage(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Run the real Unicorn-emulation-based fuzzer against an uploaded binary
    and dedupe crashes by (type, address)."""
    from siorf.binary_analysis.engine import BinaryAnalysisEngine

    await _progress(progress_callback, "create-fuzz-plan", 0.1)
    binary_path = config.get("target_binary") or target
    path = Path(str(binary_path))
    if not path.is_file():
        return {
            "findings": [{
                "id": "fuzz-crash-triage-config-required",
                "title": "Fuzzing/Crash Triage Scanner requires a configured connector or credentialed input",
                "severity": "info",
                "confidence": "high",
                "category": "Fuzzing",
                "description": "Provide target_binary (or target) as a path to an existing binary file on the server.",
                "evidence": {"module_id": "fuzz-crash-triage", "required_connectors": ["binary analysis", "AFL++", "libFuzzer", "sanitizers"]},
                "remediation": "Supply a binary file path to run the fuzzer.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    max_runtime_minutes = int(config.get("max_runtime_minutes", 5))
    max_iterations = min(2000, max(1, max_runtime_minutes) * 200)

    await _progress(progress_callback, "run-local-harness", 0.3)
    engine = BinaryAnalysisEngine(config={"binary_analysis": {}})
    findings: List[Dict[str, Any]] = []
    unique_crash_count = 0
    try:
        fuzz_result = await engine.fuzz_binary(str(path), max_iterations=max_iterations, original_filename=path.name)

        await _progress(progress_callback, "collect-crashes", 0.6)
        crashes = fuzz_result.get("crashes", [])

        await _progress(progress_callback, "dedupe-stacktraces", 0.8)
        seen = set()
        for crash in crashes:
            key = (crash.get("type"), crash.get("address"))
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "id": f"fuzz-crash-triage-{crash.get('type')}-{crash.get('address')}",
                "title": f"Fuzzing found {crash.get('type')} crash at {crash.get('address')}",
                "severity": "high" if crash.get("type") in {"SIGSEGV", "SIGILL"} else "medium",
                "confidence": "high",
                "category": "Fuzzing",
                "description": f"Unicorn-emulated fuzzing triggered a {crash.get('type')} crash at {crash.get('address')}.",
                "evidence": {"module_id": "fuzz-crash-triage", "crash": crash, "iterations_run": fuzz_result.get("iterations")},
                "remediation": "Minimize the reproducing input and investigate the crashing code path for memory-safety bugs.",
            })
        unique_crash_count = len(seen)
    finally:
        await engine.cleanup()

    await _progress(progress_callback, "minimize-repro", 0.95)

    if not findings:
        findings.append({
            "id": "fuzz-crash-triage-no-crashes",
            "title": f"Fuzzed {max_iterations} iterations with no crashes found",
            "severity": "info",
            "confidence": "medium",
            "category": "Fuzzing",
            "description": f"Ran {max_iterations} Unicorn-emulated fuzzing iterations against {path.name} with no crashes detected.",
            "evidence": {"module_id": "fuzz-crash-triage", "iterations": max_iterations},
            "remediation": "No action required; consider a longer run or a guided/coverage strategy for deeper coverage.",
        })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"iterations_run": max_iterations, "unique_crashes": unique_crash_count},
    }


async def run_business_logic(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Compare a journey's endpoints across two role sessions using the real
    AccessControlDetector, flagging role-bypass where a low-priv session gets
    a high-priv-equivalent response."""
    from siorf.detection.access_control_detector import AccessControlDetector
    from siorf.utils.http_client import HTTPClient

    role_a_headers = config.get("role_a_headers") or {}
    role_b_headers = config.get("role_b_headers") or config.get("secondary_role_profile_headers") or {}
    if not role_a_headers or not role_b_headers:
        return {
            "findings": [{
                "id": "business-logic-config-required",
                "title": "Business Logic Scanner requires a configured connector or credentialed input",
                "severity": "info",
                "confidence": "high",
                "category": "Workflow Testing",
                "description": "Provide role_a_headers and role_b_headers (e.g. two Authorization headers for a "
                "low-priv and a high-priv session) to compare access across roles.",
                "evidence": {"module_id": "business-logic", "required_connectors": ["Playwright", "authenticated DAST", "workbench replay"]},
                "remediation": "Supply two role header sets to run the comparison.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "record-user-journey", 0.15)
    endpoints = config.get("endpoints") or [target]

    await _progress(progress_callback, "compare-roles", 0.5)
    http_client = HTTPClient(config={})
    detector = AccessControlDetector(config={})
    findings: List[Dict[str, Any]] = []
    try:
        for endpoint in endpoints[: int(config.get("max_endpoints_tested", 10))]:
            try:
                low_resp = await http_client.get(endpoint, headers=role_a_headers)
                high_resp = await http_client.get(endpoint, headers=role_b_headers)
                result = detector.compare(low_resp, high_resp)
                if result.is_issue:
                    findings.append({
                        "id": f"business-logic-role-bypass-{endpoint}",
                        "title": f"Role/access-control inconsistency detected at {endpoint}",
                        "severity": "high",
                        "confidence": "high" if result.confidence >= 0.7 else "medium",
                        "category": "Workflow Testing",
                        "description": f"Comparing role_a vs role_b responses at {endpoint}: {result.reason if hasattr(result, 'reason') else 'response diff exceeded threshold'}.",
                        "evidence": {
                            "module_id": "business-logic", "endpoint": endpoint,
                            "diff_score": result.diff_score, "status_pair": result.status_pair,
                            "confidence_score": result.confidence,
                        },
                        "remediation": "Verify server-side authorization is enforced per-role/per-object, not just hidden in the UI.",
                    })
            except Exception as exc:  # noqa: BLE001
                logger.debug("Business-logic role compare failed for %s: %s", endpoint, exc)
                continue
    finally:
        await http_client.close()

    await _progress(progress_callback, "mutate-business-values", 0.8)
    await _progress(progress_callback, "attach-proof", 0.95)

    if not findings:
        findings.append({
            "id": "business-logic-no-role-issues",
            "title": "Role comparison completed; no access-control inconsistencies found",
            "severity": "info",
            "confidence": "medium",
            "category": "Workflow Testing",
            "description": f"Compared {len(endpoints)} endpoint(s) across two role sessions with no significant response divergence.",
            "evidence": {"module_id": "business-logic", "endpoints_tested": len(endpoints)},
            "remediation": "No action required from this pass.",
        })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"endpoints_tested": len(endpoints)},
    }


_CWE_TO_ASVS = {
    "CWE-89": "V5.3.4 - SQL Injection Prevention",
    "CWE-79": "V5.3.3 - XSS Prevention",
    "CWE-352": "V4.2.2 - CSRF Protection",
    "CWE-798": "V2.10 - Hardcoded Credentials",
    "CWE-611": "V5.5.2 - XXE Prevention",
    "CWE-918": "V5.2.2 - SSRF Prevention",
    "CWE-502": "V5.5.1 - Insecure Deserialization",
}


async def run_compliance_mapper(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Map a prior scanner-module run's findings to OWASP ASVS and CWE, and
    flag which findings are PCI/SOC2-relevant by severity."""
    from siorf.api.services.scanner_modules_service import get_scanner_modules_service

    scan_id = config.get("scan_id")
    if not scan_id:
        return {
            "findings": [{
                "id": "compliance-mapper-config-required",
                "title": "Compliance Mapper Scanner requires a configured connector or credentialed input",
                "severity": "info",
                "confidence": "high",
                "category": "Reporting",
                "description": "Provide config.scan_id referencing a completed scanner-module run to map its findings to a compliance framework.",
                "evidence": {"module_id": "compliance-mapper", "required_connectors": ["findings service", "report templates", "export service"]},
                "remediation": "Supply a scan_id to run the mapping.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "select-findings", 0.2)
    service = await get_scanner_modules_service()
    source_run = await service.get_run(str(scan_id))
    if not source_run:
        raise ValueError(f"No scanner-module run found for scan_id={scan_id}")

    source_findings = (source_run.get("results") or {}).get("findings", [])
    framework = str(config.get("framework") or "OWASP ASVS")

    await _progress(progress_callback, "map-controls", 0.5)
    findings: List[Dict[str, Any]] = []
    mapped_count = 0
    for f in source_findings:
        cwe = (f.get("evidence") or {}).get("cwe")
        control = _CWE_TO_ASVS.get(cwe)
        if control:
            mapped_count += 1
        findings.append({
            "id": f"compliance-mapper-{f.get('id')}",
            "title": f"{f.get('title')} -> {control or 'No direct ASVS mapping'}",
            "severity": f.get("severity", "info"),
            "confidence": "medium",
            "category": "Reporting",
            "description": f"Mapped source finding '{f.get('title')}' to {framework} control: {control or 'none identified from CWE'}.",
            "evidence": {
                "module_id": "compliance-mapper", "source_finding_id": f.get("id"), "framework": framework,
                "cwe": cwe, "mapped_control": control, "pci_relevant": f.get("severity") in {"high", "critical"},
            },
            "remediation": "Track this control mapping in your compliance evidence store alongside the original finding.",
        })

    await _progress(progress_callback, "score-evidence", 0.7)
    await _progress(progress_callback, "split-exec-technical", 0.85)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "source_scan_id": scan_id,
            "source_module": source_run.get("module_id"),
            "source_findings": len(source_findings),
            "mapped_to_control": mapped_count,
            "framework": framework,
        },
    }


async def run_sarif_hub(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Fetch a prior scanner-module run's findings and dedupe by (endpoint/file, title).

    Import of externally-authored SARIF is already handled by
    POST /api/v1/scanner-modules/sarif/import; this path covers the other
    half of the module's contract - normalizing/deduping an existing run
    when invoked through the standard run workflow with a scan_id.
    """
    from siorf.api.services.scanner_modules_service import get_scanner_modules_service

    scan_id = config.get("scan_id")
    if not scan_id:
        return {
            "findings": [{
                "id": "sarif-hub-config-required",
                "title": "SARIF Import/Export Hub requires a configured connector or credentialed input",
                "severity": "info",
                "confidence": "high",
                "category": "Workflow",
                "description": "Provide config.scan_id referencing a scanner-module run to normalize/export as SARIF, "
                "or use POST /api/v1/scanner-modules/sarif/import to import external SARIF directly.",
                "evidence": {"module_id": "sarif-hub", "required_connectors": ["GitHub code scanning", "GitLab security reports", "CI policy gates"]},
                "remediation": "Supply a scan_id to run the normalization/dedupe pass.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "import-or-select-run", 0.2)
    service = await get_scanner_modules_service()
    source_run = await service.get_run(str(scan_id))
    if not source_run:
        raise ValueError(f"No scanner-module run found for scan_id={scan_id}")
    source_findings = (source_run.get("results") or {}).get("findings", [])

    await _progress(progress_callback, "map-rules", 0.4)
    await _progress(progress_callback, "dedupe-results", 0.6)
    seen_fingerprints = set()
    findings: List[Dict[str, Any]] = []
    for f in source_findings:
        evidence = f.get("evidence") or {}
        fingerprint = (evidence.get("endpoint") or evidence.get("file"), f.get("title"))
        if fingerprint in seen_fingerprints:
            continue
        seen_fingerprints.add(fingerprint)
        findings.append(f)

    await _progress(progress_callback, "attach-evidence", 0.9)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "source_scan_id": scan_id,
            "source_module": source_run.get("module_id"),
            "duplicates_removed": len(source_findings) - len(findings),
        },
    }


async def run_kubernetes_runtime(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Connect read-only to a Kubernetes cluster (kubeconfig path or in-cluster
    config) and review cluster-admin RBAC bindings, privileged pods, and
    LoadBalancer-exposed services."""
    kubeconfig_path = config.get("kubeconfig_path")
    in_cluster = bool(config.get("in_cluster"))
    if not kubeconfig_path and not in_cluster:
        return {
            "findings": [{
                "id": "kubernetes-runtime-config-required",
                "title": "Kubernetes Runtime Scanner requires a configured connector or credentialed input",
                "severity": "info",
                "confidence": "high",
                "category": "Runtime",
                "description": "Provide config.kubeconfig_path (path to a readable kubeconfig file) or set "
                "config.in_cluster=true when running inside the target cluster with a service-account token mounted.",
                "evidence": {"module_id": "kubernetes-runtime", "required_connectors": ["Kubernetes API", "container/IaC scanner", "CSPM service"]},
                "remediation": "Supply cluster access to run RBAC/pod/service posture checks.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "connect-cluster-readonly", 0.15)
    try:
        from kubernetes import client, config as k8s_config
    except ImportError:
        return {
            "findings": [{
                "id": "kubernetes-runtime-missing-dependency",
                "title": "Kubernetes client library is not installed",
                "severity": "info",
                "confidence": "high",
                "category": "Runtime",
                "description": "The 'kubernetes' Python package is not installed on this server.",
                "evidence": {"module_id": "kubernetes-runtime"},
                "remediation": "Install the 'kubernetes' package to enable this module.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    if in_cluster:
        await asyncio.to_thread(k8s_config.load_incluster_config)
    else:
        await asyncio.to_thread(k8s_config.load_kube_config, config_file=str(kubeconfig_path))

    namespace = config.get("namespace")
    core_v1 = client.CoreV1Api()
    rbac_v1 = client.RbacAuthorizationV1Api()
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "collect-resources", 0.4)
    if namespace:
        pods = await asyncio.to_thread(core_v1.list_namespaced_pod, namespace)
        services = await asyncio.to_thread(core_v1.list_namespaced_service, namespace)
    else:
        pods = await asyncio.to_thread(core_v1.list_pod_for_all_namespaces)
        services = await asyncio.to_thread(core_v1.list_service_for_all_namespaces)

    await _progress(progress_callback, "evaluate-rbac", 0.6)
    cluster_role_bindings = await asyncio.to_thread(rbac_v1.list_cluster_role_binding)
    for binding in cluster_role_bindings.items:
        if binding.role_ref.name == "cluster-admin":
            for subject in binding.subjects or []:
                findings.append({
                    "id": f"kubernetes-runtime-cluster-admin-{binding.metadata.name}-{subject.name}",
                    "title": f"'{subject.name}' ({subject.kind}) is bound to cluster-admin via {binding.metadata.name}",
                    "severity": "high",
                    "confidence": "high",
                    "category": "Runtime",
                    "description": f"ClusterRoleBinding '{binding.metadata.name}' grants cluster-admin to {subject.kind} '{subject.name}'.",
                    "evidence": {"module_id": "kubernetes-runtime", "binding": binding.metadata.name, "subject": subject.name, "subject_kind": subject.kind},
                    "remediation": "Apply least-privilege RBAC; avoid binding cluster-admin to individual users or service accounts.",
                })

    await _progress(progress_callback, "score-workloads", 0.8)
    for pod in pods.items:
        for container in pod.spec.containers:
            sc = container.security_context
            if sc and sc.privileged:
                findings.append({
                    "id": f"kubernetes-runtime-privileged-{pod.metadata.namespace}-{pod.metadata.name}-{container.name}",
                    "title": f"Privileged container '{container.name}' in pod {pod.metadata.namespace}/{pod.metadata.name}",
                    "severity": "high",
                    "confidence": "high",
                    "category": "Runtime",
                    "description": f"Container '{container.name}' runs with securityContext.privileged=true.",
                    "evidence": {"module_id": "kubernetes-runtime", "namespace": pod.metadata.namespace, "pod": pod.metadata.name, "container": container.name},
                    "remediation": "Remove privileged: true unless strictly required; use specific capabilities instead.",
                })

    for svc in services.items:
        if svc.spec.type == "LoadBalancer":
            findings.append({
                "id": f"kubernetes-runtime-exposed-lb-{svc.metadata.namespace}-{svc.metadata.name}",
                "title": f"Service {svc.metadata.namespace}/{svc.metadata.name} is exposed via LoadBalancer",
                "severity": "medium",
                "confidence": "high",
                "category": "Runtime",
                "description": f"Service '{svc.metadata.name}' in namespace '{svc.metadata.namespace}' has type=LoadBalancer.",
                "evidence": {"module_id": "kubernetes-runtime", "namespace": svc.metadata.namespace, "service": svc.metadata.name},
                "remediation": "Confirm this service should be publicly reachable; restrict via NetworkPolicy/firewall if not.",
            })

    await _progress(progress_callback, "export-runtime-report", 0.95)

    if not findings:
        findings.append({
            "id": "kubernetes-runtime-checked",
            "title": "Cluster RBAC/pod/service posture checked without reportable issues",
            "severity": "info",
            "confidence": "high",
            "category": "Runtime",
            "description": f"Checked {len(pods.items)} pod(s) and {len(services.items)} service(s) with no reportable issues.",
            "evidence": {"module_id": "kubernetes-runtime", "pods_checked": len(pods.items), "services_checked": len(services.items)},
            "remediation": "No action required.",
        })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"pods_checked": len(pods.items), "services_checked": len(services.items)},
    }


async def run_docker_runtime(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Connect read-only to a Docker daemon and review privileged containers,
    mounted Docker sockets, and ports bound to all interfaces."""
    docker_host = config.get("docker_host")
    if not docker_host:
        return {
            "findings": [{
                "id": "docker-runtime-config-required",
                "title": "Docker Runtime Scanner requires a configured connector or credentialed input",
                "severity": "info",
                "confidence": "high",
                "category": "Runtime",
                "description": "Provide config.docker_host (e.g. 'unix:///var/run/docker.sock' or 'tcp://host:2375') reachable from this server.",
                "evidence": {"module_id": "docker-runtime", "required_connectors": ["Docker API", "container scanner", "SCA engine"]},
                "remediation": "Supply a docker_host to run runtime posture checks.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "connect-docker-readonly", 0.15)
    try:
        import docker as docker_sdk
    except ImportError:
        return {
            "findings": [{
                "id": "docker-runtime-missing-dependency",
                "title": "Docker client library is not installed",
                "severity": "info",
                "confidence": "high",
                "category": "Runtime",
                "description": "The 'docker' Python package is not installed on this server.",
                "evidence": {"module_id": "docker-runtime"},
                "remediation": "Install the 'docker' package to enable this module.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    docker_client = await asyncio.to_thread(docker_sdk.DockerClient, base_url=str(docker_host))
    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "collect-containers", 0.4)
    containers = await asyncio.to_thread(
        docker_client.containers.list, all=bool(config.get("include_stopped", False))
    )

    await _progress(progress_callback, "inspect-mounts", 0.65)
    for container in containers:
        attrs = container.attrs
        host_config = attrs.get("HostConfig", {})
        if host_config.get("Privileged"):
            findings.append({
                "id": f"docker-runtime-privileged-{container.short_id}",
                "title": f"Container '{container.name}' is running in privileged mode",
                "severity": "high",
                "confidence": "high",
                "category": "Runtime",
                "description": f"Container '{container.name}' has HostConfig.Privileged=true.",
                "evidence": {"module_id": "docker-runtime", "container": container.name, "image": container.image.tags},
                "remediation": "Remove --privileged; grant only the specific capabilities the container needs.",
            })
        for mount in attrs.get("Mounts", []):
            if mount.get("Source") == "/var/run/docker.sock":
                findings.append({
                    "id": f"docker-runtime-docker-socket-{container.short_id}",
                    "title": f"Container '{container.name}' has the Docker socket mounted",
                    "severity": "critical",
                    "confidence": "high",
                    "category": "Runtime",
                    "description": f"Container '{container.name}' mounts /var/run/docker.sock, granting effective root access to the host.",
                    "evidence": {"module_id": "docker-runtime", "container": container.name},
                    "remediation": "Remove the docker.sock mount; it grants effective root access to the host.",
                })

        ports = attrs.get("NetworkSettings", {}).get("Ports") or {}
        for container_port, bindings in ports.items():
            for binding in bindings or []:
                if binding.get("HostIp") in ("0.0.0.0", "::"):
                    findings.append({
                        "id": f"docker-runtime-exposed-port-{container.short_id}-{container_port}",
                        "title": f"Container '{container.name}' exposes {container_port} on all interfaces",
                        "severity": "low",
                        "confidence": "high",
                        "category": "Runtime",
                        "description": f"Port {container_port} is bound to {binding.get('HostIp')}, reachable from any network interface.",
                        "evidence": {"module_id": "docker-runtime", "container": container.name, "port": container_port, "host_ip": binding.get("HostIp")},
                        "remediation": "Bind to 127.0.0.1 or a specific interface unless the port must be publicly reachable.",
                    })

    await _progress(progress_callback, "map-images-to-cves", 0.85)

    if not findings:
        findings.append({
            "id": "docker-runtime-checked",
            "title": "Docker runtime posture checked without reportable issues",
            "severity": "info",
            "confidence": "high",
            "category": "Runtime",
            "description": f"Checked {len(containers)} container(s) with no reportable issues.",
            "evidence": {"module_id": "docker-runtime", "containers_checked": len(containers)},
            "remediation": "No action required.",
        })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"containers_checked": len(containers)},
    }


# AD userAccountControl is a bitmask; the "1.2.840.113556.1.4.803" LDAP
# matching-rule OID is Microsoft's standard bitwise-AND filter operator,
# used below to find accounts with a specific UAC bit set without pulling
# every account and filtering client-side.
_LDAP_BITWISE_AND_RULE = "1.2.840.113556.1.4.803"
_UAC_ACCOUNTDISABLE = 0x0002
_UAC_DONT_REQ_PREAUTH = 0x400000


async def _ldap_check_domain_admins(connection, ldap3, base_dn: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        await asyncio.to_thread(
            connection.search,
            search_base=str(base_dn),
            search_filter="(cn=Domain Admins)",
            search_scope=ldap3.SUBTREE,
            attributes=["member"],
        )
        for entry in connection.entries:
            members = entry.member.values if hasattr(entry, "member") else []
            findings.append({
                "id": "active-directory-ldap-domain-admins-membership",
                "title": f"Domain Admins group has {len(members)} member(s)",
                "severity": "medium" if len(members) > 3 else "info",
                "confidence": "medium",
                "category": "Identity",
                "description": f"Domain Admins group under {base_dn} has {len(members)} member(s).",
                "evidence": {"module_id": "active-directory-ldap", "member_count": len(members), "members": members[:20]},
                "remediation": "Minimize Domain Admins membership; use just-in-time elevation instead of standing privileged accounts.",
            })
    except Exception as exc:  # noqa: BLE001
        logger.debug("LDAP privileged-group query failed: %s", exc)
    return findings


async def _ldap_check_kerberoasting_exposure(connection, ldap3, base_dn: str) -> List[Dict[str, Any]]:
    """
    Detection only: finds user accounts with a servicePrincipalName set
    (the precondition for Kerberoasting) via a read-only LDAP attribute
    query. Never requests a Kerberos service ticket and never attempts to
    crack anything - that's a live Kerberos-protocol action against the KDC,
    a materially different (and much higher-risk) capability than this
    read-only LDAP check.
    """
    findings: List[Dict[str, Any]] = []
    try:
        await asyncio.to_thread(
            connection.search,
            search_base=str(base_dn),
            search_filter="(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))",
            search_scope=ldap3.SUBTREE,
            attributes=["sAMAccountName", "adminCount"],
        )
        accounts = [str(e.sAMAccountName) for e in connection.entries if hasattr(e, "sAMAccountName")]
        if accounts:
            privileged = [
                str(e.sAMAccountName) for e in connection.entries
                if hasattr(e, "adminCount") and e.adminCount and int(e.adminCount.value or 0) == 1
            ]
            findings.append({
                "id": "active-directory-ldap-kerberoasting-exposure",
                "title": f"{len(accounts)} user account(s) are Kerberoastable (SPN set)",
                "severity": "high" if privileged else "medium",
                "confidence": "high",
                "category": "Identity",
                "description": (
                    f"{len(accounts)} user account(s) under {base_dn} have a servicePrincipalName set, "
                    f"meaning any authenticated domain user can request a Kerberos service ticket for them "
                    f"and attempt to crack the account password offline."
                    + (f" {len(privileged)} of these are privileged (adminCount=1)." if privileged else "")
                ),
                "evidence": {"module_id": "active-directory-ldap", "spn_account_count": len(accounts),
                             "accounts": accounts[:20], "privileged_accounts": privileged[:20]},
                "remediation": "Use Group Managed Service Accounts (gMSA) instead of user accounts for "
                               "services; where that isn't possible, set a long random password (25+ "
                               "characters) and enable AES-only Kerberos encryption for the account.",
            })
    except Exception as exc:  # noqa: BLE001
        logger.debug("LDAP Kerberoasting-exposure query failed: %s", exc)
    return findings


async def _ldap_check_asrep_roasting_exposure(connection, ldap3, base_dn: str) -> List[Dict[str, Any]]:
    """
    Detection only: finds user accounts with Kerberos pre-authentication
    disabled (UAC bit DONT_REQ_PREAUTH) via a read-only LDAP attribute
    query. Never sends an AS-REQ or attempts to crack an AS-REP - see
    _ldap_check_kerberoasting_exposure's docstring for why that's out of
    scope here.
    """
    findings: List[Dict[str, Any]] = []
    try:
        await asyncio.to_thread(
            connection.search,
            search_base=str(base_dn),
            search_filter=(
                "(&(objectCategory=person)(objectClass=user)"
                f"(userAccountControl:{_LDAP_BITWISE_AND_RULE}:={_UAC_DONT_REQ_PREAUTH}))"
            ),
            search_scope=ldap3.SUBTREE,
            attributes=["sAMAccountName"],
        )
        accounts = [str(e.sAMAccountName) for e in connection.entries if hasattr(e, "sAMAccountName")]
        if accounts:
            findings.append({
                "id": "active-directory-ldap-asrep-roasting-exposure",
                "title": f"{len(accounts)} user account(s) have Kerberos pre-authentication disabled",
                "severity": "high",
                "confidence": "high",
                "category": "Identity",
                "description": (
                    f"{len(accounts)} user account(s) under {base_dn} have 'Do not require Kerberos "
                    f"preauthentication' set, meaning anyone can request an AS-REP for them without any "
                    f"credentials and attempt to crack the account password offline."
                ),
                "evidence": {"module_id": "active-directory-ldap", "asrep_account_count": len(accounts),
                             "accounts": accounts[:20]},
                "remediation": "Re-enable Kerberos pre-authentication for every account unless there is a "
                               "specific, documented reason it must stay disabled.",
            })
    except Exception as exc:  # noqa: BLE001
        logger.debug("LDAP AS-REP-roasting-exposure query failed: %s", exc)
    return findings


async def _ldap_check_disabled_accounts(connection, ldap3, base_dn: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        await asyncio.to_thread(
            connection.search,
            search_base=str(base_dn),
            search_filter=(
                "(&(objectCategory=person)(objectClass=user)"
                f"(userAccountControl:{_LDAP_BITWISE_AND_RULE}:={_UAC_ACCOUNTDISABLE}))"
            ),
            search_scope=ldap3.SUBTREE,
            attributes=["sAMAccountName"],
        )
        accounts = [str(e.sAMAccountName) for e in connection.entries if hasattr(e, "sAMAccountName")]
        if accounts:
            findings.append({
                "id": "active-directory-ldap-disabled-accounts",
                "title": f"{len(accounts)} disabled account(s) still present in the directory",
                "severity": "low",
                "confidence": "high",
                "category": "Identity",
                "description": f"{len(accounts)} disabled user account(s) under {base_dn} have not been removed.",
                "evidence": {"module_id": "active-directory-ldap", "disabled_account_count": len(accounts),
                             "accounts": accounts[:20]},
                "remediation": "Periodically review and remove disabled accounts that are no longer needed "
                               "to reduce the directory's stale-identity attack surface.",
            })
    except Exception as exc:  # noqa: BLE001
        logger.debug("LDAP disabled-account query failed: %s", exc)
    return findings


async def _ldap_check_password_policy(connection, ldap3, base_dn: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        await asyncio.to_thread(
            connection.search,
            search_base=str(base_dn),
            search_filter="(objectClass=domain)",
            search_scope=ldap3.BASE,
            attributes=["minPwdLength", "lockoutThreshold", "pwdProperties"],
        )
        for entry in connection.entries:
            min_length = int(entry.minPwdLength.value) if hasattr(entry, "minPwdLength") and entry.minPwdLength else None
            lockout_threshold = int(entry.lockoutThreshold.value) if hasattr(entry, "lockoutThreshold") and entry.lockoutThreshold else None
            pwd_properties = int(entry.pwdProperties.value) if hasattr(entry, "pwdProperties") and entry.pwdProperties else None
            complexity_enabled = bool(pwd_properties & 0x1) if pwd_properties is not None else None

            issues = []
            if min_length is not None and min_length < 8:
                issues.append(f"minimum password length is {min_length} (below 8)")
            if complexity_enabled is False:
                issues.append("password complexity requirements are disabled")
            if lockout_threshold == 0:
                issues.append("account lockout is disabled (unlimited login attempts)")

            if issues:
                findings.append({
                    "id": "active-directory-ldap-weak-password-policy",
                    "title": "Domain password policy has weak setting(s)",
                    "severity": "medium",
                    "confidence": "high",
                    "category": "Identity",
                    "description": f"Domain password policy for {base_dn}: " + "; ".join(issues) + ".",
                    "evidence": {"module_id": "active-directory-ldap", "min_pwd_length": min_length,
                                 "lockout_threshold": lockout_threshold, "complexity_enabled": complexity_enabled},
                    "remediation": "Set minimum password length to 14+ characters, enable complexity "
                                   "requirements, and set a lockout threshold (e.g. 10 attempts) to slow "
                                   "online brute-force attempts.",
                })
    except Exception as exc:  # noqa: BLE001
        logger.debug("LDAP password-policy query failed: %s", exc)
    return findings


async def run_active_directory_ldap(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Read-only LDAP posture checks: anonymous bind detection, Domain
    Admins membership review, Kerberoasting/AS-REP-Roasting exposure
    (accounts with an SPN set / pre-auth disabled - detected via an LDAP
    attribute query only; this never requests a Kerberos ticket or attempts
    to crack anything), disabled-account enumeration, and domain password
    policy review. Attempts anonymous bind first (a real, common
    misconfiguration check), falling back to explicit bind_dn/bind_password
    if provided."""
    ldap_url = config.get("ldap_url") or target
    if not ldap_url:
        return {
            "findings": [{
                "id": "active-directory-ldap-config-required",
                "title": "Active Directory / LDAP Scanner requires a configured connector or credentialed input",
                "severity": "info",
                "confidence": "high",
                "category": "Identity",
                "description": "Provide config.ldap_url (e.g. 'ldap://dc.example.com:389').",
                "evidence": {"module_id": "active-directory-ldap", "required_connectors": ["LDAP client", "identity policy mapper", "compliance mapper"]},
                "remediation": "Supply an ldap_url to run read-only posture checks.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "connect-readonly-ldap", 0.15)
    try:
        import ldap3
    except ImportError:
        return {
            "findings": [{
                "id": "active-directory-ldap-missing-dependency",
                "title": "LDAP client library is not installed",
                "severity": "info",
                "confidence": "high",
                "category": "Identity",
                "description": "The 'ldap3' Python package is not installed on this server.",
                "evidence": {"module_id": "active-directory-ldap"},
                "remediation": "Install the 'ldap3' package to enable this module.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    findings: List[Dict[str, Any]] = []
    server = ldap3.Server(str(ldap_url), get_info=ldap3.ALL)
    bind_dn = config.get("bind_dn")
    bind_password = config.get("bind_password")
    anonymous_bind = not (bind_dn and bind_password)

    try:
        if anonymous_bind:
            connection = await asyncio.to_thread(ldap3.Connection, server, auto_bind=True)
            findings.append({
                "id": "active-directory-ldap-anonymous-bind-allowed",
                "title": "LDAP server allows anonymous bind",
                "severity": "high",
                "confidence": "high",
                "category": "Identity",
                "description": f"Connected to {ldap_url} without credentials; anonymous bind is enabled.",
                "evidence": {"module_id": "active-directory-ldap", "ldap_url": str(ldap_url)},
                "remediation": "Disable anonymous LDAP bind; require authenticated access for all directory queries.",
            })
        else:
            connection = await asyncio.to_thread(
                ldap3.Connection, server, user=str(bind_dn), password=str(bind_password), auto_bind=True
            )
    except Exception as exc:  # noqa: BLE001
        return {
            "findings": [{
                "id": "active-directory-ldap-bind-failed",
                "title": "LDAP bind failed",
                "severity": "info",
                "confidence": "high",
                "category": "Identity",
                "description": f"Could not bind to {ldap_url}: anonymous bind is disabled or the server is unreachable.",
                "evidence": {"module_id": "active-directory-ldap", "error": str(exc)},
                "remediation": "Verify connectivity and, if anonymous bind is intentionally disabled, supply bind_dn/bind_password.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "collect-domain-policy", 0.5)
    base_dn = config.get("base_dn") or (server.info.naming_contexts[0] if server.info and server.info.naming_contexts else "")

    try:
        await _progress(progress_callback, "inspect-groups", 0.6)
        findings.extend(await _ldap_check_domain_admins(connection, ldap3, base_dn))

        await _progress(progress_callback, "check-kerberos-exposure", 0.7)
        findings.extend(await _ldap_check_kerberoasting_exposure(connection, ldap3, base_dn))
        findings.extend(await _ldap_check_asrep_roasting_exposure(connection, ldap3, base_dn))

        await _progress(progress_callback, "check-account-hygiene", 0.8)
        findings.extend(await _ldap_check_disabled_accounts(connection, ldap3, base_dn))

        await _progress(progress_callback, "check-password-policy", 0.9)
        findings.extend(await _ldap_check_password_policy(connection, ldap3, base_dn))
    finally:
        await asyncio.to_thread(connection.unbind)

    await _progress(progress_callback, "export-identity-risks", 0.95)

    if not findings:
        findings.append({
            "id": "active-directory-ldap-checked",
            "title": "LDAP posture checked without reportable issues",
            "severity": "info",
            "confidence": "medium",
            "category": "Identity",
            "description": f"Checked base DN {base_dn} with no reportable issues.",
            "evidence": {"module_id": "active-directory-ldap", "base_dn": str(base_dn)},
            "remediation": "No action required.",
        })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {"base_dn": str(base_dn), "anonymous_bind": anonymous_bind},
    }


async def run_network_device_posture(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """
    Router/switch/firewall audit: read-only SNMP info-gathering with the
    well-known default community strings ("public"/"private"), plus an
    optional default-credential check against the device's HTTPS/HTTP
    management UI (Basic Auth only, stop-on-first-success, small curated
    list - see _router_default_creds.py for why this is deliberately not a
    large brute-force list).

    Gate 1 (non-negotiable, checked before any network I/O): target_host
    must be contained in an active IP/CIDR row in authorized_targets.
    Mirrors siorf/network_discovery/engine.py's authorization gate.

    Gate 2: the default-credential check additionally requires
    ROUTER_CREDENTIAL_AUDIT_ENABLED=true (kill switch, default off,
    independent of RBAC - same pattern as POC_EXECUTION_ENABLED). The SNMP
    check is read-only and runs whenever the target is authorized, matching
    this module's existing "passive" risk_level for that part of the check.

    Also runs the pre-existing HTTP-based vendor fingerprinting (VMware/
    Cisco/Fortinet/Palo Alto detection via management-surface headers/body -
    ScannerModuleEngine._scan_network_device_posture) so registering this
    handler in P1_HANDLERS adds SNMP + credential checks on top of that
    behavior instead of replacing it - P1_HANDLERS takes priority over the
    engine's fallback dispatch, so skipping this call here would silently
    drop that capability from the live pipeline.
    """
    import os

    target_host = str(config.get("target_host") or target or "").strip()
    if not target_host:
        return {
            "findings": [{
                "id": "network-device-posture-config-required",
                "title": "Network Device Posture Scanner requires a target_host",
                "severity": "info",
                "confidence": "high",
                "category": "Network Device",
                "description": "Provide config.target_host (e.g. '10.0.1.1') or pass it as the scan target.",
                "evidence": {"module_id": "network-device-posture"},
                "remediation": "Supply a target_host to run SNMP and default-credential checks.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    await _progress(progress_callback, "probe-management-surface", 0.1)

    from siorf.api.dependencies import get_database
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository

    db = await get_database()
    authorized_targets_repo = AuthorizedTargetsRepository(db)
    is_authorized, _ = await authorized_targets_repo.is_network_authorized(target_host)
    if not is_authorized:
        raise ValueError(
            f"target_not_authorized: {target_host} is not contained in an authorized IP/CIDR range"
        )

    findings: List[Dict[str, Any]] = []

    await _progress(progress_callback, "fingerprint-vendor", 0.3)
    from .catalog import get_scanner_module
    from .engine import ScannerModuleEngine

    module = get_scanner_module("network-device-posture")
    vendor_findings = await ScannerModuleEngine()._scan_network_device_posture(module, target_host, config)
    findings.extend(vendor_findings)

    snmp_findings = await _check_snmp_default_communities(target_host)
    findings.extend(snmp_findings)

    await _progress(progress_callback, "collect-version-evidence", 0.5)

    credential_check_enabled = os.getenv("ROUTER_CREDENTIAL_AUDIT_ENABLED", "false").lower() in ("1", "true", "yes")
    if credential_check_enabled:
        await _progress(progress_callback, "check-tls-and-headers", 0.7)
        cred_findings = await _check_http_default_credentials(target_host, config)
        findings.extend(cred_findings)
    else:
        logger.debug("Skipping default-credential check for %s: ROUTER_CREDENTIAL_AUDIT_ENABLED is not true", target_host)

    await _progress(progress_callback, "export-device-risk", 0.95)

    if not findings:
        findings.append({
            "id": "network-device-posture-checked",
            "title": "Network device posture checked without reportable issues",
            "severity": "info",
            "confidence": "medium",
            "category": "Network Device",
            "description": f"Checked {target_host} (SNMP default communities"
                            f"{', HTTP default credentials' if credential_check_enabled else ''}) with no reportable issues.",
            "evidence": {"module_id": "network-device-posture", "target_host": target_host},
            "remediation": "No action required.",
        })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "target_host": target_host,
            "credential_check_enabled": credential_check_enabled,
        },
    }


async def _check_snmp_default_communities(target_host: str) -> List[Dict[str, Any]]:
    from siorf.network_discovery.udp_prober import decode_snmp_get_response, snmp_get_request_packet, _EchoProtocol
    import asyncio as _asyncio

    findings: List[Dict[str, Any]] = []
    system_oids = {
        "sysDescr": "1.3.6.1.2.1.1.1.0",
        "sysName": "1.3.6.1.2.1.1.5.0",
        "sysContact": "1.3.6.1.2.1.1.4.0",
        "sysLocation": "1.3.6.1.2.1.1.6.0",
    }

    for community in ("public", "private"):
        collected: Dict[str, str] = {}
        for label, oid in system_oids.items():
            loop = _asyncio.get_event_loop()
            transport = None
            try:
                transport, protocol = await loop.create_datagram_endpoint(
                    _EchoProtocol, remote_addr=(target_host, 161)
                )
                transport.sendto(snmp_get_request_packet(oid=oid, community=community))
                try:
                    await _asyncio.wait_for(protocol.done.wait(), timeout=1.5)
                except _asyncio.TimeoutError:
                    continue
                if protocol.response is not None:
                    value = decode_snmp_get_response(protocol.response)
                    if value:
                        collected[label] = value
            except Exception as exc:  # noqa: BLE001
                logger.debug("SNMP probe error for %s community=%s oid=%s: %s", target_host, community, oid, exc)
            finally:
                if transport is not None:
                    transport.close()

        if collected:
            findings.append({
                "id": f"network-device-posture-snmp-default-community-{community}",
                "title": f"SNMP responds to the default '{community}' community string",
                "severity": "high",
                "confidence": "high",
                "category": "Network Device",
                "description": (
                    f"{target_host} answered SNMP GetRequest queries using the well-known default "
                    f"community string '{community}', exposing device information without any real "
                    f"credential."
                ),
                "evidence": {"module_id": "network-device-posture", "target_host": target_host,
                             "community": community, "system_info": collected},
                "remediation": "Disable the default 'public'/'private' SNMP communities; use SNMPv3 "
                               "with authentication and encryption instead.",
            })

    return findings


async def _check_http_default_credentials(target_host: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    import aiohttp

    from ._router_default_creds import check_http_default_credentials

    findings: List[Dict[str, Any]] = []
    target_url = config.get("target_url")
    ports_csv = str(config.get("ports") or "443,8443,9443,10443")
    urls = [str(target_url)] if target_url else [
        f"https://{target_host}:{p.strip()}/" for p in ports_csv.split(",") if p.strip()
    ]

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as session:
        for url in urls[:6]:
            result = await check_http_default_credentials(session, url)
            if result:
                findings.append({
                    "id": "network-device-posture-default-http-credentials",
                    "title": "Default credentials accepted on device management UI",
                    "severity": "critical",
                    "confidence": "high",
                    "category": "Network Device",
                    "description": f"{url} accepted the default credential pair '{result['username']}' / "
                                    f"'{'<blank>' if not result['password'] else result['password']}'.",
                    "evidence": {"module_id": "network-device-posture", "url": url, "username": result["username"]},
                    "remediation": "Change the default administrative password immediately and disable "
                                   "any other factory-default accounts.",
                })
                break  # stop on first confirmed default-credential hit across all candidate URLs

    return findings


async def _resolve_role_headers(profile_id: Any, target: str) -> Dict[str, str]:
    """Resolve a role profile ID to authenticated request headers by running
    its real login flow, the same way run_authenticated_browser_dast does -
    this module reuses that resolution logic rather than duplicating it."""
    from .p0_handlers import _load_auth_dast_profile, _resolve_secret_ref, _role_headers_from_role

    profile = await _load_auth_dast_profile(profile_id)
    if not profile:
        return {}

    login_url = profile.get("login_url")
    if not login_url:
        return {}

    username_value = _resolve_secret_ref(profile.get("username_secret_ref"))
    password_value = _resolve_secret_ref(profile.get("password_secret_ref"))

    if profile.get("username_selector") and profile.get("password_selector"):
        from siorf.discovery.browser_auth import BrowserAuthHandler

        browser_auth = BrowserAuthHandler(config={"browser_crawl": {}})
        role, _storage_state = await browser_auth.run_login_flow(
            {
                "name": profile.get("name") or "role",
                "login_url": login_url,
                "username": username_value,
                "password": password_value,
                "username_selector": profile.get("username_selector"),
                "password_selector": profile.get("password_selector"),
                "submit_selector": profile.get("submit_selector", "button[type=submit], input[type=submit]"),
                "success_indicator": profile.get("success_indicator"),
            }
        )
    else:
        from siorf.discovery.auth_handler import AuthHandler

        auth_handler = AuthHandler(config={})
        role = await auth_handler.run_login_flow(
            {
                "name": profile.get("name") or "role",
                "steps": [
                    {
                        "method": "POST",
                        "url": login_url,
                        "data": {
                            profile.get("username_field", "username"): username_value,
                            profile.get("password_field", "password"): password_value,
                        },
                    }
                ],
            }
        )

    return _role_headers_from_role(role) if role else {}


async def run_authz_write_diff(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Extend the read-only multi-role authorization diff (AuthzDiffEngine,
    already used by run_authenticated_browser_dast) to state-changing
    endpoints. Endpoints must be explicitly marked safe_to_mutate=True by the
    caller - this handler never infers on its own that mutating a given
    endpoint is acceptable, matching AuthzDiffEngine's own posture."""
    from siorf.attack_engine.authz_diff_engine import AuthzDiffEngine, RoleContext

    role_a_headers = config.get("role_a_headers") or {}
    role_b_headers = config.get("role_b_headers") or {}
    if not role_a_headers and config.get("role_a_profile_id"):
        await _progress(progress_callback, "bind-role-profiles", 0.1)
        role_a_headers = await _resolve_role_headers(config.get("role_a_profile_id"), target)
    if not role_b_headers and config.get("role_b_profile_id"):
        role_b_headers = await _resolve_role_headers(config.get("role_b_profile_id"), target)

    if not role_a_headers or not role_b_headers:
        return {
            "findings": [{
                "id": "authz-write-diff-config-required",
                "title": "Multi-Role Write-Path Authorization Diff requires two resolvable role sessions",
                "severity": "info",
                "confidence": "high",
                "category": "Access Control",
                "description": "Provide role_a_profile_id/role_b_profile_id (resolvable login profiles) or "
                "role_a_headers/role_b_headers directly, for a low-priv and a high-priv session, to replay the "
                "write-path authorization matrix.",
                "evidence": {"module_id": "authz-write-diff", "required_connectors": ["AuthzDiffEngine", "authenticated DAST role profiles"]},
                "remediation": "Supply two role sessions to run the write-path comparison.",
            }],
            "statistics": _statistics([]),
            "execution_summary": {},
        }

    raw_endpoints = config.get("endpoints") or [{"url": target, "method": "GET"}]
    allow_write_methods = bool(config.get("allow_write_methods", False))
    endpoints: List[Dict[str, Any]] = []
    for raw in raw_endpoints:
        endpoint = dict(raw) if isinstance(raw, dict) else {"url": str(raw), "method": "GET"}
        method = str(endpoint.get("method") or "GET").upper()
        if method in {"POST", "PUT", "PATCH", "DELETE"} and not allow_write_methods:
            # Global opt-in gate: even an endpoint marked safe_to_mutate in
            # its own entry is skipped unless the caller separately opted
            # the whole run into write testing.
            continue
        endpoints.append(endpoint)

    await _progress(progress_callback, "mark-safe-mutation-endpoints", 0.25)
    role_contexts = [
        RoleContext(name="role-a", headers=role_a_headers),
        RoleContext(name="role-b", headers=role_b_headers),
    ]

    await _progress(progress_callback, "replay-matrix", 0.5)
    engine = AuthzDiffEngine(config={
        "max_endpoints": int(config.get("max_endpoints_tested", 20)),
        "similarity_threshold": float(config.get("role_diff_similarity_threshold", 0.85)),
    })
    try:
        result = await engine.run(endpoints, role_contexts)
    finally:
        await engine.close()

    await _progress(progress_callback, "verify-and-revert", 0.8)
    findings: List[Dict[str, Any]] = [
        {
            "id": f"authz-write-diff-{index}",
            "title": f"Write-path authorization drift detected at {finding.get('endpoint')}",
            "severity": finding.get("severity", "high"),
            "confidence": "high" if finding.get("confidence", 0.0) >= 0.7 else "medium",
            "category": "Access Control",
            "description": f"Role B received a comparable successful response to role A's write-path request "
            f"at {finding.get('endpoint')} ({finding.get('method')}), indicating broken write-path authorization.",
            "evidence": {"module_id": "authz-write-diff", **finding.get("evidence", {})},
            "remediation": "Enforce per-role/per-object authorization checks server-side on this write path, "
            "not only on the equivalent read path.",
        }
        for index, finding in enumerate(result.get("findings", []))
    ]

    await _progress(progress_callback, "attach-proof", 0.95)

    if not findings:
        findings.append({
            "id": "authz-write-diff-no-issues",
            "title": "Write-path role matrix replayed; no authorization drift found",
            "severity": "info",
            "confidence": "medium",
            "category": "Access Control",
            "description": f"Replayed {result['statistics'].get('endpoints_tested', 0)} endpoint(s) across two "
            "role sessions with no significant write-path access divergence.",
            "evidence": {"module_id": "authz-write-diff", "statistics": result.get("statistics", {})},
            "remediation": "No action required from this pass.",
        })

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "endpoints_configured": len(raw_endpoints),
            "endpoints_tested_after_gating": len(endpoints),
            "allow_write_methods": allow_write_methods,
            "authz_role_matrix": result.get("matrix", []),
            "role_diff_evidence": result.get("evidence", []),
            "authz_diff_statistics": result.get("statistics", {}),
        },
    }


P1_HANDLERS: Dict[str, Callable[..., Awaitable[Dict[str, Any]]]] = {
    "dependency-reachability": run_dependency_reachability,
    "secret-validator": run_secret_validator,
    "cloud-posture": run_cloud_posture,
    "ssrf-deep": run_ssrf_deep,
    "firmware-analysis": run_firmware_analysis,
    "fuzz-crash-triage": run_fuzz_crash_triage,
    "business-logic": run_business_logic,
    "compliance-mapper": run_compliance_mapper,
    "sarif-hub": run_sarif_hub,
    "kubernetes-runtime": run_kubernetes_runtime,
    "docker-runtime": run_docker_runtime,
    "active-directory-ldap": run_active_directory_ldap,
    "authz-write-diff": run_authz_write_diff,
    "network-device-posture": run_network_device_posture,
}
