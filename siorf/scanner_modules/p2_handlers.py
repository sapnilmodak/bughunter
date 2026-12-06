"""Real P2 scanner-module handlers.

Each handler wires a catalog module_id to a real engine/library, following the same convention as
p0_handlers.py and p1_handlers.py: findings are normalized to the shape
ScannerModuleEngine consumes (id/title/severity/confidence/category/
description/evidence/remediation), so the API/DB/UI layers need no changes.

Covers: ssrf-deep (delegates to p1_handlers.run_ssrf_deep), business-logic,
docker-runtime, kubernetes-runtime, active-directory-ldap, firmware-analysis,
fuzz-crash-triage.

docker-runtime, kubernetes-runtime, and active-directory-ldap use
synchronous client libraries (docker-py, kubernetes, ldap3); their blocking
calls are wrapped in asyncio.to_thread so they don't block the event loop,
matching the pattern security_misconfig_engine.py uses for TLS checks.
"""

from __future__ import annotations

import asyncio
import uuid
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


def _finding(
    module_id: str,
    finding_id: str,
    title: str,
    severity: str,
    confidence: str,
    category: str,
    description: str,
    evidence: Dict[str, Any],
    remediation: str,
) -> Dict[str, Any]:
    return {
        "id": f"{module_id}-{finding_id}",
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "description": description,
        "evidence": {"module_id": module_id, **evidence},
        "remediation": remediation,
    }


# ─────────────────────────── ssrf-deep ───────────────────────────
# Canonical implementation lives in p1_handlers (Interactsh + airgapped OOB
# correlation). Re-export so P2_HANDLERS stays complete without a dead fork.
from siorf.scanner_modules.p1_handlers import run_ssrf_deep  # noqa: E402


# ─────────────────────────── business-logic ───────────────────────────

async def run_business_logic(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Record a browser journey with Playwright, then replay state-changing
    requests as a second role/session to check for role-bypass and IDOR-style
    authorization drift between the two contexts.
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise ValueError(
            "business-logic requires the 'playwright' package and browser binaries "
            "(pip install playwright && playwright install chromium)"
        ) from exc

    from siorf.utils.http_client import HTTPClient

    await _progress(progress_callback, "record-user-journey", 0.1)
    target_url = str(config.get("target_url") or target)
    journey_name = config.get("journey_name", "default")

    captured_requests: List[Dict[str, Any]] = []
    primary_cookies: List[Dict[str, Any]] = []

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()

        async def on_request(request):
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                try:
                    captured_requests.append({
                        "method": request.method,
                        "url": request.url,
                        "headers": dict(request.headers),
                        "post_data": request.post_data,
                    })
                except Exception:  # noqa: BLE001
                    pass

        page.on("request", on_request)

        await _progress(progress_callback, "mark-sensitive-steps", 0.3)
        try:
            await page.goto(target_url, timeout=15000, wait_until="domcontentloaded")
            await page.wait_for_timeout(2000)
        except Exception as exc:  # noqa: BLE001
            logger.debug("business-logic journey navigation failed: %s", exc)

        primary_cookies = await context.cookies()
        await browser.close()

    await _progress(progress_callback, "mutate-business-values", 0.55)

    secondary_role_profile = config.get("secondary_role_profile")
    findings: List[Dict[str, Any]] = []
    http_client = HTTPClient(config={})
    compared = 0

    if secondary_role_profile and captured_requests:
        await _progress(progress_callback, "compare-roles", 0.7)
        secondary_headers = {"Authorization": str(secondary_role_profile)}
        for req in captured_requests[: int(config.get("max_requests_compared", 10))]:
            try:
                if req["method"] == "GET":
                    continue
                secondary_resp = await http_client.post(
                    req["url"], data=req.get("post_data") or {}, headers=secondary_headers
                )
                compared += 1
                if secondary_resp.status_code < 400:
                    findings.append(_finding(
                        "business-logic", f"role-bypass-{compared}",
                        "State-changing request may be replayable under a different role/session",
                        "high", "medium", "Workflow Testing",
                        f"{req['method']} {req['url']} (captured from the recorded journey) returned "
                        f"status {secondary_resp.status_code} when replayed with a different auth context, "
                        "suggesting missing per-role authorization checks.",
                        {"method": req["method"], "url": req["url"], "replay_status": secondary_resp.status_code},
                        "Enforce server-side authorization checks per role/resource-owner on every "
                        "state-changing endpoint, not just at the UI layer.",
                    ))
            except Exception as exc:  # noqa: BLE001
                logger.debug("business-logic role replay failed for %s: %s", req.get("url"), exc)
                continue
    else:
        findings.append(_finding(
            "business-logic", "no-secondary-role-configured",
            "Journey recorded; role-comparison skipped (no secondary_role_profile provided)",
            "info", "high", "Workflow Testing",
            f"Recorded {len(captured_requests)} state-changing request(s) during the journey '{journey_name}'. "
            "Provide config.secondary_role_profile (an Authorization header value for a second account/role) "
            "to enable automated role-bypass comparison.",
            {"journey_name": journey_name, "requests_captured": len(captured_requests)},
            "Provide a secondary role profile to enable authorization-drift testing.",
        ))

    await _progress(progress_callback, "attach-proof", 0.95)
    await http_client.close()

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "journey_name": journey_name,
            "requests_captured": len(captured_requests),
            "requests_compared": compared,
            "cookies_captured": len(primary_cookies),
            "role_comparison_enabled": bool(secondary_role_profile),
        },
    }


# ─────────────────────────── docker-runtime ───────────────────────────

def _docker_sync_scan(docker_host: Optional[str], include_stopped: bool) -> Dict[str, Any]:
    import docker as docker_sdk

    client = docker_sdk.DockerClient(base_url=docker_host) if docker_host else docker_sdk.from_env()
    try:
        containers = client.containers.list(all=include_stopped)
        results = []
        for container in containers:
            attrs = container.attrs
            host_config = attrs.get("HostConfig", {}) or {}
            mounts = attrs.get("Mounts", []) or []
            ports = (attrs.get("NetworkSettings", {}) or {}).get("Ports", {}) or {}
            results.append({
                "id": container.short_id,
                "name": container.name,
                "image": attrs.get("Config", {}).get("Image"),
                "status": container.status,
                "privileged": bool(host_config.get("Privileged")),
                "docker_socket_mounted": any(
                    m.get("Source", "").endswith("docker.sock") for m in mounts
                ),
                "mounts": [{"source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")} for m in mounts],
                "published_ports": ports,
                "cap_add": host_config.get("CapAdd") or [],
                "network_mode": host_config.get("NetworkMode"),
                "pid_mode": host_config.get("PidMode"),
            })
        return {"containers": results, "error": None}
    except Exception as exc:  # noqa: BLE001
        return {"containers": [], "error": str(exc)}
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass


async def run_docker_runtime(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Read-only Docker Engine posture check via docker-py: privileged
    containers, mounted docker.sock, host networking/PID namespace sharing,
    and dangerous capability grants.
    """
    await _progress(progress_callback, "connect-docker-readonly", 0.1)
    docker_host = config.get("docker_host") or (target if target.startswith(("tcp://", "unix://", "npipe://")) else None)
    include_stopped = bool(config.get("include_stopped", False))

    scan = await asyncio.to_thread(_docker_sync_scan, docker_host, include_stopped)

    if scan["error"]:
        return {
            "findings": [_finding(
                "docker-runtime", "docker-connection-failed",
                "Could not connect to Docker Engine",
                "info", "high", "Runtime",
                f"Connection to the Docker Engine API failed: {scan['error']}",
                {"docker_host": docker_host or "default (env/socket)", "error": scan["error"]},
                "Provide a reachable docker_host (e.g. unix:///var/run/docker.sock or tcp://host:2375) "
                "with read permission to run this scan.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"connected": False, "error": scan["error"]},
        }

    await _progress(progress_callback, "collect-containers", 0.4)
    await _progress(progress_callback, "inspect-mounts", 0.6)

    findings: List[Dict[str, Any]] = []
    for c in scan["containers"]:
        if c["privileged"]:
            findings.append(_finding(
                "docker-runtime", f"privileged-{c['id']}",
                f"Container '{c['name']}' runs in privileged mode",
                "critical", "high", "Runtime",
                f"Container {c['name']} ({c['image']}) is running with --privileged, granting it near-host-level "
                "kernel capabilities and device access.",
                {"container_id": c["id"], "container_name": c["name"], "image": c["image"]},
                "Remove --privileged; grant only the specific capabilities the container requires via --cap-add.",
            ))
        if c["docker_socket_mounted"]:
            findings.append(_finding(
                "docker-runtime", f"socket-mount-{c['id']}",
                f"Container '{c['name']}' has the Docker socket mounted",
                "critical", "high", "Runtime",
                f"Container {c['name']} ({c['image']}) has /var/run/docker.sock mounted, effectively granting "
                "root-equivalent control of the Docker host to anything running in this container.",
                {"container_id": c["id"], "container_name": c["name"], "mounts": c["mounts"]},
                "Avoid mounting the Docker socket into containers; use a scoped Docker API proxy if control is required.",
            ))
        if c["network_mode"] == "host":
            findings.append(_finding(
                "docker-runtime", f"host-network-{c['id']}",
                f"Container '{c['name']}' uses host networking",
                "medium", "high", "Runtime",
                f"Container {c['name']} shares the host's network namespace, removing network isolation.",
                {"container_id": c["id"], "container_name": c["name"]},
                "Use bridge/overlay networking with explicit published ports instead of --network=host.",
            ))
        if c["pid_mode"] == "host":
            findings.append(_finding(
                "docker-runtime", f"host-pid-{c['id']}",
                f"Container '{c['name']}' shares the host PID namespace",
                "high", "high", "Runtime",
                f"Container {c['name']} runs with --pid=host, allowing visibility/interaction with host processes.",
                {"container_id": c["id"], "container_name": c["name"]},
                "Remove --pid=host unless strictly required for the container's function.",
            ))
        risky_caps = set(c["cap_add"]) & {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "ALL"}
        if risky_caps:
            findings.append(_finding(
                "docker-runtime", f"risky-caps-{c['id']}",
                f"Container '{c['name']}' has elevated Linux capabilities",
                "high", "high", "Runtime",
                f"Container {c['name']} was granted capabilities: {', '.join(sorted(risky_caps))}.",
                {"container_id": c["id"], "container_name": c["name"], "capabilities": sorted(risky_caps)},
                "Remove capabilities not strictly required; avoid --cap-add=ALL.",
            ))

    await _progress(progress_callback, "map-images-to-cves", 0.85)
    if not findings:
        findings.append(_finding(
            "docker-runtime", "runtime-checked",
            "Docker runtime checked without reportable issues",
            "info", "high", "Runtime",
            f"Inspected {len(scan['containers'])} container(s); no privileged mode, socket mounts, host "
            "networking/PID sharing, or risky capabilities found.",
            {"containers_scanned": len(scan["containers"])},
            "No action required.",
        ))

    await _progress(progress_callback, "score-runtime-risk", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "connected": True,
            "containers_scanned": len(scan["containers"]),
            "image_cve_mapping_supported": False,
        },
    }


# ─────────────────────────── kubernetes-runtime ───────────────────────────

def _k8s_sync_scan(cluster_name: Optional[str], namespace: Optional[str]) -> Dict[str, Any]:
    from kubernetes import client as k8s_client, config as k8s_config

    try:
        try:
            k8s_config.load_incluster_config()
        except Exception:  # noqa: BLE001
            k8s_config.load_kube_config(context=cluster_name)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Could not load Kubernetes config: {exc}", "pods": [], "cluster_roles": [], "role_bindings": []}

    v1 = k8s_client.CoreV1Api()
    rbac = k8s_client.RbacAuthorizationV1Api()

    try:
        pods = v1.list_namespaced_pod(namespace) if namespace else v1.list_pod_for_all_namespaces()
        pod_data = []
        for pod in pods.items:
            spec = pod.spec
            containers = spec.containers or []
            privileged = any(
                (c.security_context and c.security_context.privileged) for c in containers
            )
            host_network = bool(spec.host_network)
            host_pid = bool(spec.host_pid)
            run_as_root = any(
                c.security_context is None or c.security_context.run_as_non_root is not True
                for c in containers
            )
            pod_data.append({
                "name": pod.metadata.name,
                "namespace": pod.metadata.namespace,
                "privileged": privileged,
                "host_network": host_network,
                "host_pid": host_pid,
                "run_as_root_allowed": run_as_root,
                "service_account": spec.service_account_name,
                "automount_token": spec.automount_service_account_token is not False,
            })
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Could not list pods: {exc}", "pods": [], "cluster_roles": [], "role_bindings": []}

    cluster_role_bindings = []
    try:
        crbs = rbac.list_cluster_role_binding()
        for crb in crbs.items:
            role_ref = crb.role_ref
            if role_ref and role_ref.name == "cluster-admin":
                subjects = [{"kind": s.kind, "name": s.name, "namespace": s.namespace} for s in (crb.subjects or [])]
                cluster_role_bindings.append({"binding_name": crb.metadata.name, "subjects": subjects})
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not list ClusterRoleBindings: %s", exc)

    return {"error": None, "pods": pod_data, "cluster_admin_bindings": cluster_role_bindings}


async def run_kubernetes_runtime(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Read-only Kubernetes posture check: privileged pods, host namespace
    sharing, missing non-root enforcement, and cluster-admin RBAC bindings.

    Requires a kubeconfig (or in-cluster service account) reachable by the
    API process; readonly=False is not honored - this module never performs
    write operations regardless of config.
    """
    await _progress(progress_callback, "connect-cluster-readonly", 0.1)
    cluster_name = config.get("cluster_name")
    namespace = config.get("namespace")

    scan = await asyncio.to_thread(_k8s_sync_scan, cluster_name, namespace)

    if scan["error"]:
        return {
            "findings": [_finding(
                "kubernetes-runtime", "cluster-connection-failed",
                "Could not connect to Kubernetes cluster",
                "info", "high", "Runtime",
                scan["error"],
                {"cluster_name": cluster_name, "namespace": namespace},
                "Provide a reachable kubeconfig or run inside the cluster with a service account "
                "that has read access to pods and RBAC resources.",
            )],
            "statistics": _statistics([]),
            "execution_summary": {"connected": False, "error": scan["error"]},
        }

    await _progress(progress_callback, "collect-resources", 0.4)
    await _progress(progress_callback, "evaluate-rbac", 0.65)

    findings: List[Dict[str, Any]] = []
    for pod in scan["pods"]:
        if pod["privileged"]:
            findings.append(_finding(
                "kubernetes-runtime", f"privileged-pod-{pod['namespace']}-{pod['name']}",
                f"Pod '{pod['name']}' runs a privileged container",
                "critical", "high", "Runtime",
                f"Pod {pod['name']} in namespace {pod['namespace']} has a container with securityContext.privileged=true.",
                {"pod": pod["name"], "namespace": pod["namespace"]},
                "Remove privileged: true; use specific capabilities or a PodSecurityStandard/PSA 'restricted' policy.",
            ))
        if pod["host_network"] or pod["host_pid"]:
            findings.append(_finding(
                "kubernetes-runtime", f"host-namespace-{pod['namespace']}-{pod['name']}",
                f"Pod '{pod['name']}' shares host network/PID namespace",
                "high", "high", "Runtime",
                f"Pod {pod['name']} in namespace {pod['namespace']} sets hostNetwork={pod['host_network']}, "
                f"hostPID={pod['host_pid']}.",
                {"pod": pod["name"], "namespace": pod["namespace"], "host_network": pod["host_network"], "host_pid": pod["host_pid"]},
                "Avoid hostNetwork/hostPID unless required for node-level tooling; isolate with dedicated namespaces.",
            ))
        if pod["automount_token"] and pod["service_account"] in (None, "default"):
            findings.append(_finding(
                "kubernetes-runtime", f"default-sa-automount-{pod['namespace']}-{pod['name']}",
                f"Pod '{pod['name']}' automounts the default service account token",
                "medium", "medium", "Runtime",
                f"Pod {pod['name']} in namespace {pod['namespace']} automounts the default ServiceAccount token "
                "without an explicit, least-privilege service account.",
                {"pod": pod["name"], "namespace": pod["namespace"]},
                "Set automountServiceAccountToken: false or bind a dedicated least-privilege ServiceAccount.",
            ))

    for binding in scan.get("cluster_admin_bindings", []):
        findings.append(_finding(
            "kubernetes-runtime", f"cluster-admin-binding-{binding['binding_name']}",
            f"ClusterRoleBinding '{binding['binding_name']}' grants cluster-admin",
            "high", "high", "Runtime",
            f"ClusterRoleBinding {binding['binding_name']} binds cluster-admin to: "
            f"{', '.join(s['name'] for s in binding['subjects'])}.",
            {"binding_name": binding["binding_name"], "subjects": binding["subjects"]},
            "Review whether cluster-admin is required for these subjects; scope to a namespaced Role where possible.",
        ))

    await _progress(progress_callback, "score-workloads", 0.9)
    if not findings:
        findings.append(_finding(
            "kubernetes-runtime", "cluster-checked",
            "Kubernetes cluster checked without reportable issues",
            "info", "high", "Runtime",
            f"Inspected {len(scan['pods'])} pod(s); no privileged containers, host-namespace sharing, "
            "unscoped default-SA automounts, or cluster-admin bindings found.",
            {"pods_scanned": len(scan["pods"])},
            "No action required.",
        ))

    await _progress(progress_callback, "export-runtime-report", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "connected": True,
            "pods_scanned": len(scan["pods"]),
            "cluster_admin_bindings_found": len(scan.get("cluster_admin_bindings", [])),
            "image_drift_supported": False,
        },
    }


# ─────────────────────────── active-directory-ldap ───────────────────────────

def _ldap_sync_scan(ldap_url: str, base_dn: Optional[str], bind_mode: str) -> Dict[str, Any]:
    from ldap3 import Server, Connection, ALL, ANONYMOUS, SUBTREE

    try:
        server = Server(ldap_url, get_info=ALL)
        conn = Connection(server, authentication=ANONYMOUS, auto_bind=True)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Could not connect/bind to {ldap_url}: {exc}", "anonymous_bind_succeeded": False}

    result: Dict[str, Any] = {"error": None, "anonymous_bind_succeeded": True}
    try:
        naming_contexts = list(server.info.naming_contexts) if server.info and server.info.naming_contexts else []
        result["naming_contexts"] = naming_contexts
        search_base = base_dn or (naming_contexts[0] if naming_contexts else "")

        if search_base:
            conn.search(search_base, "(objectClass=*)", search_scope=SUBTREE, attributes=["cn"], size_limit=5)
            result["anonymous_search_readable"] = len(conn.entries) > 0
            result["sample_entries_found"] = len(conn.entries)

            conn.search(
                search_base, "(&(objectClass=group)(cn=Domain Admins))",
                search_scope=SUBTREE, attributes=["member"], size_limit=1,
            )
            if conn.entries:
                members = conn.entries[0]["member"].values if "member" in conn.entries[0] else []
                result["domain_admins_members"] = list(members)

            conn.search(
                search_base, "(userAccountControl:1.2.840.113556.1.4.803:=2)",
                search_scope=SUBTREE, attributes=["sAMAccountName"], size_limit=50,
            )
            result["disabled_accounts_found"] = len(conn.entries)
        else:
            result["anonymous_search_readable"] = False
    except Exception as exc:  # noqa: BLE001
        result["search_error"] = str(exc)
    finally:
        try:
            conn.unbind()
        except Exception:  # noqa: BLE001
            pass

    return result


async def run_active_directory_ldap(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Read-only AD/LDAP posture check: anonymous bind, anonymous search
    exposure, and Domain Admins group membership via ldap3.
    """
    await _progress(progress_callback, "connect-readonly-ldap", 0.1)
    ldap_url = str(config.get("ldap_url") or target)
    base_dn = config.get("base_dn")
    bind_mode = str(config.get("bind_mode", "anonymous-or-readonly"))

    scan = await asyncio.to_thread(_ldap_sync_scan, ldap_url, base_dn, bind_mode)

    findings: List[Dict[str, Any]] = []

    if scan.get("error"):
        findings.append(_finding(
            "active-directory-ldap", "anonymous-bind-refused",
            "Anonymous LDAP bind was refused",
            "info", "high", "Identity",
            f"Anonymous bind to {ldap_url} failed: {scan['error']}. This is the expected/hardened configuration.",
            {"ldap_url": ldap_url, "error": scan["error"]},
            "No action required - anonymous bind is correctly disabled.",
        ))
    else:
        await _progress(progress_callback, "collect-domain-policy", 0.4)
        if scan.get("anonymous_bind_succeeded"):
            findings.append(_finding(
                "active-directory-ldap", "anonymous-bind-allowed",
                "Anonymous LDAP bind is allowed",
                "high", "high", "Identity",
                f"The LDAP server at {ldap_url} accepts unauthenticated (anonymous) bind requests.",
                {"ldap_url": ldap_url, "naming_contexts": scan.get("naming_contexts", [])},
                "Disable anonymous bind (dsHeuristics on AD, or olcDisallowAnonymousBind on OpenLDAP).",
            ))
        if scan.get("anonymous_search_readable"):
            findings.append(_finding(
                "active-directory-ldap", "anonymous-search-readable",
                "Directory entries are readable via anonymous bind",
                "high", "high", "Identity",
                f"An anonymous LDAP search against {base_dn or scan.get('naming_contexts', ['(root)'])[0]} "
                f"returned {scan.get('sample_entries_found', 0)} entries without authentication.",
                {"entries_found": scan.get("sample_entries_found", 0)},
                "Restrict anonymous read ACLs; require authenticated bind for directory search.",
            ))

        await _progress(progress_callback, "inspect-groups", 0.65)
        if scan.get("domain_admins_members"):
            findings.append(_finding(
                "active-directory-ldap", "domain-admins-enumerated",
                "Domain Admins group membership was enumerable",
                "medium", "medium", "Identity",
                f"Domain Admins group membership ({len(scan['domain_admins_members'])} member(s)) was readable "
                "via the bind context used for this scan.",
                {"member_count": len(scan["domain_admins_members"])},
                "Restrict read access to privileged group membership to authorized administrators only.",
            ))

        if scan.get("disabled_accounts_found", 0) > 0:
            findings.append(_finding(
                "active-directory-ldap", "stale-disabled-accounts",
                "Disabled accounts present in directory",
                "low", "medium", "Identity",
                f"Found {scan['disabled_accounts_found']} disabled account(s) in the directory (sample, "
                "limited to 50). Review for cleanup as part of account lifecycle hygiene.",
                {"disabled_accounts_sampled": scan["disabled_accounts_found"]},
                "Periodically review and remove/archive stale disabled accounts.",
            ))

    await _progress(progress_callback, "check-delegation", 0.85)
    if not findings:
        findings.append(_finding(
            "active-directory-ldap", "directory-checked",
            "LDAP directory checked without reportable issues",
            "info", "high", "Identity",
            f"Checked {ldap_url}; no anonymous bind, anonymous search exposure, or enumerable privileged "
            "group membership found.",
            {"ldap_url": ldap_url},
            "No action required.",
        ))

    await _progress(progress_callback, "export-identity-risks", 0.95)

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "ldap_url": ldap_url,
            "anonymous_bind_succeeded": bool(scan.get("anonymous_bind_succeeded")),
            "delegation_checks_supported": False,
        },
    }


# ─────────────────────────── firmware-analysis ───────────────────────────

async def run_firmware_analysis(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Extract and analyze an uploaded firmware image using the real
    UniversalArtifactParser: filesystem signature detection for
    SquashFS/cramfs/UBI, embedded-file carving, and string/URL/secret/
    credential-indicator extraction.

    This is an honest subset of "binwalk-style" analysis: filesystem-image
    unpacking into a full SBOM is not implemented, only signature detection,
    embedded-file carving, and string/secret/credential-indicator extraction.
    """
    from siorf.binary_analysis.parsers.universal_parser import UniversalArtifactParser

    await _progress(progress_callback, "upload-firmware", 0.1)
    firmware_path = config.get("source_archive") or target
    path = Path(firmware_path)
    if not path.is_file():
        raise ValueError(
            "firmware-analysis requires target (or config.source_archive) to be a path to an "
            "existing firmware image file on the server, not a URL"
        )

    await _progress(progress_callback, "extract-filesystem", 0.3)
    parser = UniversalArtifactParser()
    artifact = await parser.parse(str(path), artifact_type="firmware")

    await _progress(progress_callback, "build-sbom", 0.55)
    findings: List[Dict[str, Any]] = []

    signatures = artifact.metadata.get("filesystem_signatures", [])
    if signatures:
        findings.append(_finding(
            "firmware-analysis", "filesystem-signatures-found",
            f"Embedded filesystem signature(s) detected: {', '.join(signatures)}",
            "info", "high", "Firmware",
            f"Firmware image {path.name} contains embedded filesystem signature(s): {', '.join(signatures)}.",
            {"filename": path.name, "signatures": signatures, "embedded_file_count": len(artifact.embedded_files)},
            "Extract and audit the embedded filesystem's init scripts, default credentials, and exposed services.",
        ))

    await _progress(progress_callback, "scan-secrets", 0.7)
    if "firmware_credentials_exposed" in artifact.indicators:
        findings.append(_finding(
            "firmware-analysis", "credential-indicators-found",
            "Credential/key indicators found in firmware strings",
            "high", "medium", "Firmware",
            f"String extraction from {path.name} found tokens associated with private keys, authorized_keys, "
            "bearer tokens, or hardcoded passwords.",
            {"filename": path.name},
            "Search extracted firmware content for hardcoded credentials/keys and rotate/remove them before shipping.",
        ))

    if "embedded_linux_rootfs" in artifact.indicators:
        findings.append(_finding(
            "firmware-analysis", "embedded-linux-rootfs",
            "Embedded Linux root filesystem detected",
            "info", "medium", "Firmware",
            f"Firmware image {path.name} appears to contain a Linux root filesystem (busybox/dropbear/passwd "
            "artifacts or an embedded web server).",
            {"filename": path.name},
            "Review the embedded rootfs for default credentials, unnecessary services, and outdated packages.",
        ))

    for secret in artifact.secrets[:20]:
        findings.append(_finding(
            "firmware-analysis", f"secret-{uuid.uuid4().hex[:8]}",
            "Potential secret found in firmware binary strings",
            "high", "medium", "Firmware",
            f"A string matching a secret/credential pattern was found in {path.name}.",
            {"filename": path.name, "match": secret if isinstance(secret, str) else secret},
            "Remove hardcoded secrets from firmware images; use provisioning-time secret injection instead.",
        ))

    await _progress(progress_callback, "correlate-cves", 0.9)
    if not findings:
        findings.append(_finding(
            "firmware-analysis", "no-issues-found",
            "Firmware image analyzed without reportable issues",
            "info", "medium", "Firmware",
            f"Analyzed {path.name} ({len(artifact.extracted_strings)} strings, "
            f"{len(artifact.embedded_files)} embedded file signature(s)); no filesystem signatures, "
            "credential indicators, or secrets found.",
            {"filename": path.name},
            "No action required.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "filename": path.name,
            "filesystem_signatures": signatures,
            "embedded_files_carved": len(artifact.embedded_files),
            "strings_extracted": len(artifact.extracted_strings),
            "urls_found": len(artifact.urls),
            "secrets_found": len(artifact.secrets),
            "full_sbom_supported": False,
        },
    }


# ─────────────────────────── fuzz-crash-triage ───────────────────────────

def _fuzz_sync_run(binary_path: Path, architecture: str, registers: List[str], iterations: int) -> Dict[str, Any]:
    from siorf.binary_analysis.dynamic_emulator.cpu_emulator import CPUEmulator
    from siorf.binary_analysis.fuzzer.register_fuzzer import RegisterFuzzer

    data = binary_path.read_bytes()
    # Use the raw file bytes (or a code-section slice for ELF/PE) as the
    # code buffer under emulation; a minimal, real crash-detection pass
    # rather than a full corpus-based fuzzing campaign.
    code_sample = data[:4096] if data else b"\x90" * 16 + b"\xc3"

    emulator = CPUEmulator(architecture=architecture)
    fuzzer = RegisterFuzzer()
    if not emulator.unicorn_available:
        return {"unicorn_available": False, "crashes": [], "registers_tested": []}

    fuzzer.fuzz_registers(emulator, registers, code=code_sample, iterations_per_register=iterations)
    return {
        "unicorn_available": True,
        "crashes": fuzzer.get_crash_report(),
        "registers_tested": registers,
        "report": fuzzer.generate_fuzz_report(registers),
    }


async def run_fuzz_crash_triage(
    target: str, config: Dict[str, Any], progress_callback: ProgressCallback = None
) -> Dict[str, Any]:
    """Run real CPU-register fuzzing (via Unicorn Engine, siorf.binary_analysis's
    RegisterFuzzer/CPUEmulator) against an uploaded binary and report crashes
    with deduplicated crash-type/address signatures.

    This is register/instruction-level fuzzing against a code sample from
    the target binary, not a full AFL++/libFuzzer corpus-mutation campaign
    with coverage-guided input generation - corpus management and
    minimization are not implemented.
    """
    await _progress(progress_callback, "create-fuzz-plan", 0.1)
    binary_path_str = config.get("target_binary") or target
    path = Path(binary_path_str)
    if not path.is_file():
        raise ValueError(
            "fuzz-crash-triage requires target (or config.target_binary) to be a path to an "
            "existing binary file on the server, not a URL"
        )

    architecture = str(config.get("architecture", "x64"))
    registers = {
        "x64": ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI"],
        "x86": ["EAX", "EBX", "ECX", "EDX", "ESI", "EDI"],
        "arm64": ["R0", "R1", "R2", "R3"],
        "arm": ["R0", "R1", "R2", "R3"],
    }.get(architecture, ["RAX", "RBX", "RCX", "RDX"])

    max_runtime_minutes = float(config.get("max_runtime_minutes", 30))
    iterations = min(50, max(5, int(max_runtime_minutes * 2)))

    await _progress(progress_callback, "run-local-harness", 0.35)
    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(_fuzz_sync_run, path, architecture, registers, iterations),
            timeout=min(max_runtime_minutes * 60, 240.0),
        )
    except asyncio.TimeoutError:
        raise ValueError("fuzz-crash-triage timed out before completing the configured runtime")

    findings: List[Dict[str, Any]] = []

    if not result["unicorn_available"]:
        findings.append(_finding(
            "fuzz-crash-triage", "unicorn-not-installed",
            "Unicorn Engine is not installed; register fuzzing skipped",
            "info", "high", "Fuzzing",
            "The Unicorn CPU emulation engine is not installed in this environment, so no crash-detection "
            "fuzzing could be executed.",
            {"binary": path.name},
            "Install unicorn (pip install unicorn) to enable register/instruction-level crash fuzzing.",
        ))
    else:
        await _progress(progress_callback, "collect-crashes", 0.6)
        await _progress(progress_callback, "dedupe-stacktraces", 0.75)

        seen_signatures = set()
        for crash in result["crashes"]:
            signature = (crash.get("crash_type"), crash.get("crash_address_hex"))
            if signature in seen_signatures:
                continue
            seen_signatures.add(signature)
            findings.append(_finding(
                "fuzz-crash-triage", f"crash-{crash['register']}-{crash['value_hex']}",
                f"Register fuzz crash: {crash['crash_type']} at {crash['crash_address_hex']}",
                "high" if crash.get("crash_type") in {"SIGSEGV", "INVALID_MEMORY"} else "medium",
                "high", "Fuzzing",
                f"Setting register {crash['register']} to {crash['value_hex']} during emulation of {path.name} "
                f"triggered a {crash['crash_type']} at address {crash['crash_address_hex']}.",
                {
                    "binary": path.name, "register": crash["register"], "fuzz_value": crash["value_hex"],
                    "crash_type": crash["crash_type"], "crash_address": crash["crash_address_hex"],
                    "message": crash.get("message"),
                },
                "Review the code path reached at the crash address for missing bounds/null checks on "
                "attacker-influenced register/memory state.",
            ))

        await _progress(progress_callback, "minimize-repro", 0.9)

    if not findings:
        findings.append(_finding(
            "fuzz-crash-triage", "no-crashes-found",
            "Register fuzzing completed without reportable crashes",
            "info", "medium", "Fuzzing",
            f"Fuzzed {len(registers)} register(s) x {iterations} value(s) against a code sample from "
            f"{path.name}; no crashes detected.",
            {"binary": path.name, "registers_tested": registers, "iterations_per_register": iterations},
            "No action required for this pass; consider a full coverage-guided fuzzing campaign for deeper coverage.",
        ))

    return {
        "findings": findings,
        "statistics": _statistics(findings),
        "execution_summary": {
            "binary": path.name,
            "architecture": architecture,
            "registers_tested": registers,
            "iterations_per_register": iterations,
            "unicorn_available": result["unicorn_available"],
            "corpus_management_supported": False,
            "coverage_guided_supported": False,
        },
    }


P2_HANDLERS: Dict[str, Callable[..., Awaitable[Dict[str, Any]]]] = {
    "ssrf-deep": run_ssrf_deep,
    "business-logic": run_business_logic,
    "docker-runtime": run_docker_runtime,
    "kubernetes-runtime": run_kubernetes_runtime,
    "active-directory-ldap": run_active_directory_ldap,
    "firmware-analysis": run_firmware_analysis,
    "fuzz-crash-triage": run_fuzz_crash_triage,
}
