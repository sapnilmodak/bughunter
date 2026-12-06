"""Pure pipeline logic: node catalog, graph validation, finding flow, gate and report.

Nothing here does I/O. The runner (``service.py``) executes the nodes.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from siorf.controller.scan_profiles import SCAN_PROFILES

MAX_NODES = 25
MAX_EDGES = 60
MAX_FINDINGS = 2000
# Findings kept on a gate or report node for the result views; the report holds the full list.
MAX_ITEMS = 500

# Nodes that scan the snapshot of a connected Git Repository node.
REPO_SCANNERS = ("sast", "sca", "secrets", "cspm", "container", "code_audit")
# Every node that produces findings.
SCANNERS = (*REPO_SCANNERS, "web_scan", "authz_diff", "auth_dast", "scanner_module", "purple_phase", "mobile", "binary")
# Network nodes. Their output is an inventory summary, not findings.
INVENTORY = ("recon", "asm", "network_discovery")
SEVERITIES = ("info", "low", "medium", "high", "critical")
_RANK = {name: index for index, name in enumerate(SEVERITIES)}
CSPM_MODES = ("terraform", "cloudformation", "helm")
BINARY_PROFILES = ("quick", "deep", "malware", "mobile", "firmware", "exploitability")
MOBILE_EXTENSIONS = (".apk", ".ipa")
MAX_TEXT = 4000
MAX_AUTHZ_ENDPOINTS = 25
_READ_METHODS = ("GET", "HEAD", "OPTIONS")
# Config keys whose values are secrets. ``*_ref`` keys only name where a secret lives.
_SECRET_MARKERS = ("password", "token", "secret", "key", "authorization", "auth_header", "cookie")
_NODE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class PipelineError(ValueError):
    """A graph or run request that cannot be accepted. The message is shown to the user."""


def _param(key: str, label: str, kind: str, default: Any, **extra: Any) -> Dict[str, Any]:
    return {"key": key, "label": label, "kind": kind, "default": default, **extra}


_CAMPAIGN = _param("campaign_id", "Campaign ID", "string", "", placeholder="only if your deployment requires it")


def _node(label: str, group: str, accepts: List[str], permission: Optional[str], description: str,
          params: Optional[List[Dict[str, Any]]] = None, config: Optional[str] = None,
          enabled_default: bool = True) -> Dict[str, Any]:
    return {
        "label": label, "group": group, "accepts": accepts, "permission": permission,
        "description": description, "params": params or [], "config": config,
        "enabled_default": enabled_default,
    }


# Free wiring: any step may follow any other. Only a report ends a branch. What flows along a
# connection (repository snapshot, findings, inventory) is inherited by every step further down,
# and ``check_runnable`` rejects wirings that could not produce a truthful result.
_STEPS = ["git_source", *INVENTORY, *SCANNERS, "verify", "gate"]

# type -> definition. ``accepts`` lists the node types allowed to connect into this node.
# A connection from an inventory node only makes the target node wait for it.
CATALOG: Dict[str, Dict[str, Any]] = {
    "git_source": _node(
        "Git Repository", "Source", list(_STEPS), None,
        "Clones a repository once and passes the snapshot to the connected scanners.",
        [_param("repo_url", "Repository URL", "string", "", required=True,
                placeholder="https://github.com/org/repo.git"),
         _param("ref", "Branch or tag", "string", "", placeholder="default branch")]),
    "recon": _node(
        "Recon", "Discovery", list(_STEPS), "recon:create",
        "Subdomain, port and endpoint discovery against an authorized target.",
        [_param("target", "Domain", "string", "", required=True, placeholder="example.com"), _CAMPAIGN],
        config="recon"),
    "asm": _node(
        "Attack Surface", "Discovery", list(_STEPS), "asm:create",
        "Recon plus an attack-surface inventory snapshot for an authorized domain.",
        [_param("target", "Domain", "string", "", required=True, placeholder="example.com"), _CAMPAIGN],
        config="recon"),
    "network_discovery": _node(
        "Network Discovery", "Discovery", list(_STEPS), "network_discovery:create",
        "Host and service discovery inside an authorized IP or CIDR range.",
        [_param("target", "IP or CIDR", "string", "", required=True, placeholder="10.0.1.0/24"), _CAMPAIGN],
        config="network_discovery", enabled_default=False),
    "sast": _node(
        "SAST", "Code", list(_STEPS), "sast:create",
        "Static vulnerability-pattern scan of the source code.",
        [_param("deep_scan", "Deep dataflow pass", "boolean", False)], config="sast"),
    "sca": _node(
        "SCA", "Code", list(_STEPS), "sca:create",
        "Dependency vulnerability check against OSV.dev.", config="sca"),
    "secrets": _node(
        "Secrets", "Code", list(_STEPS), "secrets:create",
        "Searches the working tree and Git history for exposed secrets.", config="secrets"),
    "cspm": _node(
        "CSPM (IaC)", "Code", list(_STEPS), "cspm:create",
        "Misconfiguration scan of Terraform, CloudFormation or Helm files.",
        [_param("mode", "File type", "select", "terraform", options=list(CSPM_MODES))], config="cspm"),
    "container": _node(
        "Container", "Code", list(_STEPS), "container:create",
        "Lints the Dockerfiles, Compose files and Kubernetes manifests found in the repository.",
        config="container"),
    "code_audit": _node(
        "Code Audit", "Code", list(_STEPS), "code_audit:create",
        "Project-wide code audit with dependency and SAST passes.", config="code_audit"),
    "web_scan": _node(
        "Web Scan", "Application", list(_STEPS), "scans:create",
        "Dynamic web vulnerability scan of an authorized URL.",
        [_param("target", "URL", "string", "", required=True, placeholder="https://app.example.com"),
         _param("profile", "Scan profile", "select", "active-safe", options=list(SCAN_PROFILES)), _CAMPAIGN]),
    "authz_diff": _node(
        "Authz Diff", "Application", list(_STEPS), "authz_diff:create",
        "Replays read-only requests as two login roles to find broken access control.",
        [_param("target", "URL", "string", "", required=True, placeholder="https://app.example.com"),
         _param("endpoints", "Endpoints (one URL per line)", "text", "", required=True,
                placeholder="https://app.example.com/api/orders/1"),
         _param("role_a", "Role A login profile", "choice", "", required=True, source="dast_profiles"),
         _param("role_b", "Role B login profile", "choice", "", required=True, source="dast_profiles"),
         _CAMPAIGN]),
    "auth_dast": _node(
        "Authenticated DAST", "Application", list(_STEPS), "scans:create",
        "Browser crawl and safe probes of an application after signing in with a saved login profile.",
        [_param("target", "URL", "string", "", required=True, placeholder="https://app.example.com"),
         _param("login_profile", "Login profile", "choice", "", required=True, source="dast_profiles"),
         _param("role_b", "Second role (optional)", "choice", "", source="dast_profiles"),
         _CAMPAIGN]),
    "scanner_module": _node(
        "Scanner Module", "Application", list(_STEPS), "scans:create",
        "Runs one module of the scanner catalog (headers, TLS, API, DNS, nuclei, sqlmap and others).",
        [_param("module_id", "Module", "choice", "", required=True, source="scanner_modules"),
         _param("target", "Target", "string", "", required=True, placeholder="https://app.example.com"),
         _param("config", "Options (JSON, no secrets)", "text", "", placeholder='{"max_depth": 2}'),
         _CAMPAIGN]),
    "purple_phase": _node(
        "Purple Team Phase", "Team", list(_STEPS), "scans:create",
        "Runs one automated phase of an existing purple-team run. Exploit phases stay manual.",
        [_param("phase", "Run and phase", "choice", "", required=True, source="purple_phases"),
         _param("target", "URL", "string", "", required=True, placeholder="https://app.example.com"),
         _CAMPAIGN]),
    "mobile": _node(
        "Mobile App", "Application", list(_STEPS), "mobile:create",
        "Static analysis of an uploaded APK or IPA.",
        [_param("file_id", "APK or IPA file", "file", "", required=True, accept=",".join(MOBILE_EXTENSIONS))],
        config="mobile"),
    "binary": _node(
        "Binary Analysis", "Application", list(_STEPS), "scans:create",
        "Static and dynamic analysis of an uploaded binary.",
        [_param("file_id", "Binary file", "file", "", required=True, accept=""),
         _param("profile", "Analysis profile", "select", "deep", options=list(BINARY_PROFILES))],
        config="binary_analysis"),
    "verify": _node(
        "Verify & Filter", "Process", list(_STEPS), None,
        "Merges findings, removes duplicates and filters by severity and confidence. It does not run exploits.",
        [_param("min_severity", "Minimum severity", "select", "low", options=list(SEVERITIES)),
         _param("include_needs_review", "Keep needs-review findings", "boolean", True)]),
    "gate": _node(
        "Quality Gate", "Process", list(_STEPS), None,
        "Passes or fails the run by finding counts. An incomplete scan never passes. Leave a limit empty for no limit.",
        [_param("max_critical", "Max critical", "number", 0),
         _param("max_high", "Max high", "number", 0),
         _param("max_medium", "Max medium", "number", None)]),
    "report": _node(
        "Report", "Output", list(_STEPS), None,
        "Builds a Markdown report from everything connected to it."),
}


def _clean_params(node_type: str, raw: Dict[str, Any], label: str) -> Dict[str, Any]:
    cleaned: Dict[str, Any] = {}
    for spec in CATALOG[node_type]["params"]:
        key, kind = spec["key"], spec["kind"]
        value = raw.get(key, spec["default"])
        if kind in ("string", "file", "choice"):
            if value is None:
                value = ""
            if not isinstance(value, str) or len(value) > 500 or any(c in value for c in "\r\n\x00"):
                raise PipelineError(f"{label}: {spec['label']} must be a single line of at most 500 characters")
            value = value.strip()
        elif kind == "text":
            if value is None:
                value = ""
            if not isinstance(value, str) or len(value) > MAX_TEXT or "\x00" in value:
                raise PipelineError(f"{label}: {spec['label']} must be text of at most {MAX_TEXT} characters")
            value = value.replace("\r\n", "\n").strip()
        elif kind == "boolean":
            if not isinstance(value, bool):
                raise PipelineError(f"{label}: {spec['label']} must be true or false")
        elif kind == "select":
            if value not in spec["options"]:
                raise PipelineError(f"{label}: {spec['label']} must be one of {', '.join(spec['options'])}")
        elif kind == "number":
            if value == "":
                value = None
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100000):
                raise PipelineError(f"{label}: {spec['label']} must be a whole number from 0 to 100000, or empty")
        cleaned[key] = value
    if node_type == "scanner_module":
        module_config_of(cleaned["config"])
    return cleaned


def _secret_keys(value: Any) -> List[str]:
    if isinstance(value, dict):
        found = [
            str(k) for k in value
            if any(m in str(k).lower() for m in _SECRET_MARKERS) and not str(k).lower().endswith("_ref")
        ]
        return found + [k for item in value.values() for k in _secret_keys(item)]
    if isinstance(value, list):
        return [k for item in value for k in _secret_keys(item)]
    return []


def module_config_of(text: str) -> Dict[str, Any]:
    """The Scanner Module options. Secrets are refused: a pipeline definition is stored and shared."""
    if not text:
        return {}
    try:
        config = json.loads(text)
    except ValueError as exc:
        raise PipelineError("Scanner Module: Options must be valid JSON") from exc
    if not isinstance(config, dict):
        raise PipelineError("Scanner Module: Options must be a JSON object")
    secrets = _secret_keys(config)
    if secrets:
        raise PipelineError(
            f"Scanner Module: secrets ({', '.join(sorted(set(secrets)))}) cannot be stored in a pipeline; "
            "use a login profile or a *_ref key")
    return config


def authz_endpoints_of(text: str) -> List[Dict[str, str]]:
    """``URL`` or ``METHOD URL`` lines. Write methods are only available on the Authz Diff page."""
    endpoints: List[Dict[str, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        method, url = ("GET", parts[0]) if len(parts) == 1 else (parts[0].upper(), parts[1])
        if len(parts) > 2 or method not in _READ_METHODS or urlparse(url).scheme not in ("http", "https"):
            raise PipelineError(
                f"Authz Diff: '{line.strip()[:80]}' must be an http(s) URL, optionally after GET, HEAD or OPTIONS")
        endpoints.append({"url": url, "method": method})
    if not endpoints or len(endpoints) > MAX_AUTHZ_ENDPOINTS:
        raise PipelineError(f"Authz Diff: give 1 to {MAX_AUTHZ_ENDPOINTS} endpoints")
    return endpoints


def validate_graph(graph: Any) -> Dict[str, Any]:
    """Structural validation used when saving. Returns the normalized graph.

    Required parameters and connections are checked by ``check_runnable`` so a draft can be saved.
    """
    if not isinstance(graph, dict):
        raise PipelineError("graph must be an object with nodes and edges")
    nodes, edges = graph.get("nodes"), graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise PipelineError("graph.nodes and graph.edges must be lists")
    if len(nodes) > MAX_NODES or len(edges) > MAX_EDGES:
        raise PipelineError(f"A pipeline is limited to {MAX_NODES} nodes and {MAX_EDGES} connections")

    clean_nodes: List[Dict[str, Any]] = []
    types: Dict[str, str] = {}
    for node in nodes:
        if not isinstance(node, dict):
            raise PipelineError("Every node must be an object")
        node_id, node_type = node.get("id"), node.get("type")
        if not isinstance(node_id, str) or not _NODE_ID.match(node_id) or node_id in types:
            raise PipelineError("Every node needs a unique id of letters, digits, '-' or '_'")
        if not isinstance(node_type, str) or node_type not in CATALOG:
            raise PipelineError(f"Unknown node type: {node_type}")
        position = node.get("position") if isinstance(node.get("position"), dict) else {}
        try:
            point = {axis: float(position.get(axis, 0)) for axis in ("x", "y")}
        except (TypeError, ValueError) as exc:
            raise PipelineError("Node positions must be numbers") from exc
        params = node.get("params") or {}
        if not isinstance(params, dict):
            raise PipelineError("Node params must be an object")
        title = node.get("label")
        if title is not None and (not isinstance(title, str) or len(title) > 60 or any(c in title for c in "\r\n\x00")):
            raise PipelineError("A step name must be a single line of at most 60 characters")
        types[node_id] = node_type
        clean_nodes.append({
            "id": node_id, "type": node_type, "position": point,
            "params": _clean_params(node_type, params, CATALOG[node_type]["label"]),
        })
        if title and title.strip():
            clean_nodes[-1]["label"] = title.strip()

    clean_edges: List[Dict[str, str]] = []
    seen = set()
    for edge in edges:
        if not isinstance(edge, dict):
            raise PipelineError("Every connection must be an object")
        source, target = edge.get("source"), edge.get("target")
        if not isinstance(source, str) or not isinstance(target, str) or source not in types or target not in types:
            raise PipelineError("A connection refers to a node that does not exist")
        if types[source] not in CATALOG[types[target]]["accepts"]:
            raise PipelineError(
                f"{CATALOG[types[source]]['label']} cannot connect to {CATALOG[types[target]]['label']}")
        if (source, target) not in seen:
            seen.add((source, target))
            clean_edges.append({"source": source, "target": target})

    result = {"nodes": clean_nodes, "edges": clean_edges}
    topological_order(result)
    return result


def parents_of(graph: Dict[str, Any]) -> Dict[str, List[str]]:
    parents: Dict[str, List[str]] = {node["id"]: [] for node in graph["nodes"]}
    for edge in graph["edges"]:
        parents[edge["target"]].append(edge["source"])
    return parents


def topological_order(graph: Dict[str, Any]) -> List[str]:
    parents = parents_of(graph)
    order: List[str] = []
    done: set = set()
    while len(order) < len(parents):
        ready = [n for n, above in parents.items() if n not in done and all(p in done for p in above)]
        if not ready:
            raise PipelineError("The pipeline contains a loop")
        order.extend(ready)
        done.update(ready)
    return order


def ancestors_of(graph: Dict[str, Any]) -> Dict[str, set]:
    """Every step upstream of each step."""
    parents = parents_of(graph)
    above: Dict[str, set] = {}
    for node_id in topological_order(graph):
        above[node_id] = set()
        for parent in parents[node_id]:
            above[node_id] |= {parent} | above[parent]
    return above


def repo_consumers(graph: Dict[str, Any], git_id: str) -> List[str]:
    """The repository scanner types that will receive this Git node's snapshot."""
    above = ancestors_of(graph)
    return [n["type"] for n in graph["nodes"] if n["type"] in REPO_SCANNERS and git_id in above[n["id"]]]


def check_runnable(graph: Dict[str, Any]) -> None:
    if not graph["nodes"]:
        raise PipelineError("The pipeline has no nodes")
    types = {node["id"]: node["type"] for node in graph["nodes"]}
    parents = parents_of(graph)
    upstream = ancestors_of(graph)
    for node in graph["nodes"]:
        node_type, definition = node["type"], CATALOG[node["type"]]
        label = node.get("label") or definition["label"]
        for spec in definition["params"]:
            if spec.get("required") and not node["params"].get(spec["key"]):
                raise PipelineError(f"{label}: {spec['label']} is required")
        before = [types[p] for p in upstream[node["id"]]]
        if node_type in REPO_SCANNERS and before.count("git_source") != 1:
            raise PipelineError(f"{label} needs exactly one Git Repository before it")
        # Without a scanner upstream a gate would pass on nothing at all.
        if node_type in ("verify", "gate") and not any(t in SCANNERS for t in before):
            raise PipelineError(f"{label} needs at least one scanner before it")
        if node_type == "report" and not parents[node["id"]]:
            raise PipelineError("Report needs at least one node connected to it")
        if node_type == "authz_diff":
            authz_endpoints_of(node["params"]["endpoints"])
            if node["params"]["role_a"] == node["params"]["role_b"]:
                raise PipelineError("Authz Diff: pick two different login profiles")
        if node_type == "git_source" and not repo_consumers(graph, node["id"]):
            raise PipelineError("Git Repository is not connected to any scanner")


def check_repo_url(repo_url: str, allow_local_paths: bool) -> None:
    """Reject URLs that read the server's own disk (unless configured) or carry credentials."""
    parsed = urlparse(repo_url)
    if not allow_local_paths and parsed.scheme not in ("https", "ssh", "git"):
        raise PipelineError("Git Repository: only https, ssh and git URLs are allowed")
    if parsed.password or (parsed.scheme in ("http", "https") and parsed.username):
        raise PipelineError("Git Repository: do not put credentials in the URL, it is stored with the pipeline")


# ---------------------------------------------------------------------- findings

def _severity(value: Any) -> str:
    text = str(value or "").lower()
    if text == "moderate":
        return "medium"
    return text if text in _RANK else "info"


def _first(item: Dict[str, Any], *keys: str) -> str:
    for key in keys:
        if item.get(key) not in (None, ""):
            return str(item[key])
    return ""


def _common(scanner: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    """Map one engine's finding onto the shared shape."""
    line = raw.get("line")
    if scanner in ("scanner_module", "auth_dast"):
        evidence = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
        rule = _first(raw, "id", "vulnerability", "category")
        title = _first(raw, "title", "description", "vulnerability")
        location = _first(evidence, "url", "uri", "endpoint", "target") or _first(raw, "endpoint")
        subject = _first(evidence, "parameter", "rule_id") or _first(raw, "parameter")
        line = evidence.get("line")
    elif scanner in ("web_scan", "authz_diff", "purple_phase"):
        rule = _first(raw, "vulnerability", "type", "test_id")
        title = _first(raw, "description", "vulnerability", "type")
        location = _first(raw, "endpoint", "url")
        subject = f"{_first(raw, 'method')} {_first(raw, 'parameter')}".strip()
    elif scanner == "binary":
        rule = _first(raw, "type")
        title = _first(raw, "description", "type")
        location = _first(raw, "file")
        subject = _first(raw, "address", "function")
    elif _first(raw, "vulnerability_id") and _first(raw, "package"):
        # Dependency findings: SCA and container image packages.
        rule = _first(raw, "vulnerability_id")
        title = _first(raw, "summary", "vulnerability_id")
        location = _first(raw, "manifest_file", "file", "source_layer")
        subject = f"{raw.get('package')}@{raw.get('installed_version', '')}"
    else:
        rule = _first(raw, "rule_id", "category")
        title = _first(raw, "title", "description", "issue", "rule_id")
        location = _first(raw, "file", "location")
        subject = _first(raw, "resource_name", "commit_sha", "service", "component", "path")
    return {
        "scanner": scanner, "severity": _severity(raw.get("severity")), "rule": rule[:200],
        "title": title[:300], "location": location[:500], "line": line if isinstance(line, int) else None,
        "subject": subject[:200], "tier": raw.get("confidence_tier"),
    }


def _secret_key(raw: Dict[str, Any]) -> Optional[tuple]:
    """What identifies one leaked value across the working tree and Git history.

    Only the redacted form is available. A snippet that is entirely masked cannot tell two
    values apart, so it never matches.
    """
    snippet = str(raw.get("redacted_snippet") or "")
    if not snippet.strip("*"):
        return None
    return raw.get("rule_id"), raw.get("file"), raw.get("line"), snippet


def _fold_secret_history(items: List[Any]) -> List[Any]:
    """A committed secret is found in the tree and again in history: report it once."""
    def kept(raw: Any) -> bool:
        return (isinstance(raw, dict) and raw.get("confidence_tier") != "suppressed"
                and str(raw.get("status") or "").lower().replace("-", "_") != "false_positive")

    history = {_secret_key(r) for r in items if kept(r) and r.get("source") == "git_history"} - {None}
    current = {_secret_key(r) for r in items if kept(r) and r.get("source") == "working_tree"} - {None}
    out: List[Any] = []
    for raw in items:
        key = _secret_key(raw) if isinstance(raw, dict) else None
        if key in current and key in history:
            if raw.get("source") == "git_history":
                continue
            title = _first(raw, "title", "description", "rule_id")
            raw = {**raw, "title": f"{title[:270]} (also in Git history)"}
        out.append(raw)
    return out


def normalize_findings(scanner: str, results: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """One scanner result -> (findings in a common shape, reasons the scan is incomplete).

    Findings the engine itself marked ``suppressed`` or false positive are not passed on.
    """
    out: List[Dict[str, Any]] = []
    items = results.get("findings") or []
    if scanner == "secrets":
        items = _fold_secret_history(items)
    for raw in items:
        if not isinstance(raw, dict) or raw.get("confidence_tier") == "suppressed":
            continue
        if str(raw.get("status") or "").lower().replace("-", "_") == "false_positive":
            continue
        out.append(_common(scanner, raw))

    incomplete: List[str] = [f"{scanner}: {reason}" for reason in results.get("incomplete") or []]
    if results.get("truncated"):
        incomplete.append(f"{scanner}: results were truncated at the engine's finding limit")
    if results.get("dependencies_unchecked"):
        incomplete.append(f"{scanner}: {results['dependencies_unchecked']} dependencies could not be checked")
    if scanner == "sca" and not results.get("manifests_parsed"):
        incomplete.append("sca: no dependency manifest was parsed")
    if scanner == "cspm" and not results.get("files_parsed"):
        incomplete.append("cspm: no file of the selected type was parsed")
    return out, incomplete


def merge_findings(groups: List[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Union without duplicates, most severe first."""
    unique: Dict[tuple, Dict[str, Any]] = {}
    for group in groups:
        for f in group:
            key = (f["scanner"], f["rule"], f["location"], f["line"], f["subject"])
            unique.setdefault(key, f)
    return sorted(unique.values(), key=lambda f: -_RANK[f["severity"]])


def apply_filter(findings: List[Dict[str, Any]], params: Dict[str, Any]) -> List[Dict[str, Any]]:
    floor = _RANK[params["min_severity"]]
    return [
        f for f in findings
        if _RANK[f["severity"]] >= floor
        and (params["include_needs_review"] or f.get("tier") != "needs_review")
    ]


def severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = Counter(f["severity"] for f in findings)
    return {name: counts.get(name, 0) for name in reversed(SEVERITIES)}


def evaluate_gate(findings: List[Dict[str, Any]], incomplete: List[str], params: Dict[str, Any]) -> Dict[str, Any]:
    counts = severity_counts(findings)
    breaches = [
        f"{counts[level]} {level} finding(s), limit {params['max_' + level]}"
        for level in ("critical", "high", "medium")
        if params.get("max_" + level) is not None and counts[level] > params["max_" + level]
    ]
    verdict = "failed" if breaches else "inconclusive" if incomplete else "passed"
    return {"verdict": verdict, "breaches": breaches, "incomplete": list(incomplete)}


def worst_verdict(verdicts: List[Optional[str]]) -> Optional[str]:
    for verdict in ("failed", "inconclusive", "passed"):
        if verdict in verdicts:
            return verdict
    return None


def _cell(value: Any) -> str:
    """Scanned content is untrusted: keep it inside one Markdown table cell, with no markup."""
    text = " ".join(str(value if value is not None else "").split())
    for char, replacement in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("|", "\\|"),
                              ("[", "\\["), ("]", "\\]"), ("`", "'")):
        text = text.replace(char, replacement)
    return text


def build_report(
    name: str, findings: List[Dict[str, Any]], incomplete: List[str],
    gates: List[Dict[str, Any]], inventory: List[Dict[str, Any]], sources: List[str],
) -> str:
    lines = [f"# Pipeline report: {_cell(name)}", ""]
    if sources:
        lines += ["## Sources", "", *[f"- {_cell(s)}" for s in sources], ""]
    if gates:
        lines += ["## Quality gates", ""]
        for gate in gates:
            lines.append(f"- **{gate['verdict'].upper()}**")
            lines += [f"  - {_cell(reason)}" for reason in gate["breaches"]]
        lines.append("")
    if incomplete:
        lines += ["## Incomplete coverage", "", *[f"- {_cell(reason)}" for reason in incomplete], ""]
    for item in inventory:
        lines += [f"## {_cell(item.get('label'))}: {_cell(item.get('target'))}", ""]
        counts = item.get("counts") or {}
        lines += [f"- {_cell(key)}: {_cell(value)}" for key, value in counts.items()] or ["- no counts reported"]
        lines.append("")
    counts = severity_counts(findings)
    lines += ["## Findings", "", ", ".join(f"{level}: {count}" for level, count in counts.items()), ""]
    if findings:
        lines += ["| Severity | Scanner | Rule | Location | Description |", "|---|---|---|---|---|"]
        for f in findings:
            location = f["location"] + (f":{f['line']}" if f.get("line") else "")
            if f["subject"]:
                location = f"{location} ({f['subject']})" if location else f["subject"]
            lines.append("| " + " | ".join(
                _cell(v) for v in (f["severity"], f["scanner"], f["rule"], location, f["title"])) + " |")
    else:
        lines.append("No findings reached this report.")
    return "\n".join(lines) + "\n"
