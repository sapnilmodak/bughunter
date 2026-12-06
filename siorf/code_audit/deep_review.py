"""Deep evidence-first review helpers for code-audit and unified repo review."""

from __future__ import annotations

import json
import re
import zipfile
from collections import Counter
from io import BytesIO
from pathlib import PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Tuple


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
LOW_SIGNAL_PARTS = {
    "/test/", "/tests/", "/testdata/", "/testing/", "__tests__", "/docs/", "/doc/",
    "/examples/", "/example/", "/fixtures/", "/fixture/", "/mocks/", "/mock/",
    "/__mocks__/", "/demo/", "/samples/", "/sample/", ".spec.", ".test.",
}
# Filename conventions for test/mock/fixture files that a directory-substring
# check misses - most importantly Go's `x_test.go` and Python's `test_x.py` /
# `x_test.py` / `conftest.py`, plus JS/TS `x.test.ts` / `x.spec.js`.
_LOW_SIGNAL_FILE_RE = re.compile(
    r"(?:^|/)test_[^/]*\.py$"
    r"|(?:^|/)conftest\.py$"
    r"|_test\.(?:go|py|ts|tsx|js|jsx|rb|java|rs|kt|php|cc|cpp|c|cs|swift|scala)$"
    r"|\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$"
    r"|(?:^|/)[^/]*(?:[._-]mock|mock[._-]|[._-]fixture|[._-]stub)[^/]*$",
    re.IGNORECASE,
)
MANIFEST_NAMES = (
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "requirements.txt",
    "pyproject.toml", "poetry.lock", "pom.xml", "build.gradle", "Dockerfile", ".env.example",
    "docker-compose.yml", "docker-compose.yaml", ".gitlab-ci.yml",
)
CI_MARKERS = ("/.github/workflows/", "/.gitlab-ci.yml", "/azure-pipelines", "/Jenkinsfile", "/circleci/")

# --- Impact/fix knowledge base ---------------------------------------------
# Maps a CWE to (short name, concrete business/attacker consequence) and to a
# concrete remediation, so the report reads like a specialist wrote it instead
# of printing one generic line per module. Covers the weaknesses our SAST,
# secrets, dependency and container engines actually emit.
_CWE_IMPACT: Dict[str, Tuple[str, str]] = {
    "CWE-89": ("SQL Injection", "an attacker can read, modify, or destroy database contents and may pivot to full host compromise"),
    "CWE-79": ("Cross-Site Scripting", "an attacker can run script in victims' browsers to steal sessions, act as the user, or deface the app"),
    "CWE-78": ("OS Command Injection", "an attacker can execute arbitrary operating-system commands on the server"),
    "CWE-77": ("Command Injection", "an attacker can inject and run arbitrary commands in the host context"),
    "CWE-94": ("Code Injection", "an attacker can inject and execute arbitrary code in the application runtime"),
    "CWE-95": ("Eval Injection", "untrusted data reaches a dynamic eval and runs as code"),
    "CWE-22": ("Path Traversal", "an attacker can read or write files outside the intended directory, exposing secrets or overwriting code"),
    "CWE-98": ("Remote File Inclusion", "an attacker can include and execute remote or attacker-controlled files"),
    "CWE-434": ("Unrestricted File Upload", "an attacker can upload and then execute a malicious file on the server"),
    "CWE-502": ("Insecure Deserialization", "an attacker can achieve remote code execution or object injection via crafted serialized data"),
    "CWE-611": ("XML External Entity (XXE)", "an attacker can read local files, perform SSRF, or exhaust resources via crafted XML"),
    "CWE-918": ("Server-Side Request Forgery", "an attacker can make the server call internal services, cloud metadata, or arbitrary hosts"),
    "CWE-601": ("Open Redirect", "an attacker can redirect victims to a malicious site for phishing or token theft"),
    "CWE-352": ("Cross-Site Request Forgery", "an attacker can force a logged-in victim's browser to perform state-changing actions"),
    "CWE-287": ("Improper Authentication", "an attacker can bypass authentication and act as another user"),
    "CWE-306": ("Missing Authentication", "a sensitive function is reachable with no authentication at all"),
    "CWE-862": ("Missing Authorization", "a user can reach data or actions they should not be allowed to"),
    "CWE-863": ("Incorrect Authorization", "authorization checks can be bypassed to reach restricted data or actions"),
    "CWE-269": ("Improper Privilege Management", "an attacker can gain elevated privileges"),
    "CWE-798": ("Hardcoded Credentials", "anyone with source or image access gains the embedded credential and everything it unlocks"),
    "CWE-259": ("Hardcoded Password", "anyone with source access gains the embedded password"),
    "CWE-321": ("Hardcoded Cryptographic Key", "the embedded key lets an attacker decrypt or forge protected data"),
    "CWE-327": ("Broken/Weak Cryptography", "protected data can be decrypted or forged because a broken or weak algorithm is used"),
    "CWE-328": ("Weak Hash", "a weak hash lets an attacker find collisions or crack stored values"),
    "CWE-330": ("Insufficient Randomness", "predictable values let an attacker guess tokens, keys, or IDs"),
    "CWE-338": ("Weak PRNG for Security", "a non-cryptographic RNG makes security tokens predictable"),
    "CWE-312": ("Cleartext Storage of Sensitive Data", "sensitive data stored in cleartext is readable by anyone with storage access"),
    "CWE-319": ("Cleartext Transmission", "sensitive data sent in cleartext can be intercepted on the network"),
    "CWE-200": ("Sensitive Information Exposure", "sensitive information is disclosed to unauthorized actors"),
    "CWE-209": ("Error Message Information Leak", "verbose errors reveal internals useful for further attacks"),
    "CWE-20": ("Improper Input Validation", "malformed input can drive the code into an unsafe state"),
    "CWE-915": ("Mass Assignment", "an attacker can set fields they should not control by injecting extra parameters"),
    "CWE-1333": ("Regular Expression DoS", "a crafted input can hang the process with catastrophic regex backtracking"),
    "CWE-400": ("Uncontrolled Resource Consumption", "an attacker can exhaust CPU, memory, or connections to cause denial of service"),
    "CWE-732": ("Incorrect Permission Assignment", "over-permissive permissions expose the resource to unauthorized actors"),
}
_CWE_FIX: Dict[str, str] = {
    "CWE-89": "Use parameterized queries / prepared statements (or a trusted ORM); never build SQL by string concatenation.",
    "CWE-79": "Context-encode all output, use an auto-escaping template engine, and apply a strict Content-Security-Policy.",
    "CWE-78": "Avoid the shell; pass arguments as an array to exec APIs and validate them against an allowlist.",
    "CWE-77": "Avoid the shell; pass arguments as an array to exec APIs and validate them against an allowlist.",
    "CWE-94": "Remove dynamic eval/exec of untrusted data; use safe parsers and allowlists.",
    "CWE-95": "Remove dynamic eval of untrusted data; use a safe parser instead.",
    "CWE-22": "Canonicalize and validate paths against an allowlisted base directory; reject '..' segments.",
    "CWE-434": "Validate file type by content, store uploads outside the web root, and never execute uploaded files.",
    "CWE-502": "Do not deserialize untrusted data; use JSON with schema validation, or sign and verify payloads.",
    "CWE-611": "Disable external entity and DTD resolution in the XML parser.",
    "CWE-918": "Allowlist outbound hosts, resolve and pin IPs, and block link-local/cloud-metadata ranges.",
    "CWE-601": "Validate redirect targets against an allowlist of internal paths.",
    "CWE-352": "Add anti-CSRF tokens (or SameSite=Strict cookies) and verify them on every state-changing request.",
    "CWE-862": "Add a server-side authorization check on every protected resource and action.",
    "CWE-863": "Fix the authorization logic so it cannot be bypassed, and add deny-by-default checks.",
    "CWE-798": "Remove the hardcoded secret, rotate it, purge it from history, and load it from a secret manager at runtime.",
    "CWE-259": "Remove the hardcoded password, rotate it, and load it from a secret manager at runtime.",
    "CWE-321": "Remove the embedded key, rotate it, and load it from a KMS/secret manager.",
    "CWE-327": "Switch to a vetted modern algorithm (AES-GCM, SHA-256+) using the platform crypto library defaults.",
    "CWE-328": "Replace the weak hash with SHA-256+ (or a password hash like Argon2/bcrypt for credentials).",
    "CWE-330": "Use a cryptographically secure RNG for any security-relevant value.",
    "CWE-338": "Use a cryptographically secure RNG (secrets / os.urandom / SecureRandom) for tokens and keys.",
    "CWE-312": "Encrypt sensitive data at rest and restrict access to the storage.",
    "CWE-319": "Enforce TLS for all sensitive traffic and disable plaintext fallbacks.",
    "CWE-1333": "Bound the regex (anchors/possessive quantifiers) or validate input length before matching.",
}
_SEVERITY_IMPACT = {
    "critical": "At critical severity this can lead to full system or data compromise and should block release.",
    "high": "At high severity this exposes sensitive data or functionality and should be fixed before release.",
    "medium": "At medium severity this weakens the security posture and should be scheduled for remediation.",
    "low": "At low severity this is a hardening/hygiene item to address opportunistically.",
}
_KIND_IMPACT = {
    "secrets": "Credential exposure can allow unauthorized access, data access, or billing abuse.",
    "sast": "This code pattern may become exploitable if attacker-controlled data reaches it.",
    "container": "Runtime/container posture may be weaker than expected in production.",
    "cspm": "Cloud/IaC configuration may expose data, identity, or infrastructure control paths.",
    "dependency_risk": "Dependency resolution may drift or pull unreviewed code into production builds.",
    "code_audit": "Implementation evidence suggests the feature may be incomplete, mocked, hardcoded, or not production-backed.",
}


def _normalize_cwe(raw: Any) -> str:
    text = str(raw or "").strip().upper()
    if not text:
        return ""
    match = re.search(r"(\d+)", text)
    return f"CWE-{match.group(1)}" if match else ""


def enrich_code_audit_results(
    results: Dict[str, Any],
    zip_bytes: bytes,
    *,
    reviewer_mode: str = "production_readiness",
    repo_url: Optional[str] = None,
    ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Attach repo-ingestion, build/test, workflow, PR-comment, and verdict data."""
    dep = dependency_risk(zip_bytes)
    modules = {"code_audit": results, "dependency_risk": dep}
    build = build_test_evidence(zip_bytes)
    workflow = build_workflow_graph(modules, zip_bytes)
    pr_comments = build_pr_comments(modules)
    verdict = final_verdict(pr_comments, workflow.get("broken_edges") or [], build.get("warnings") or [])
    enriched = dict(results)
    enriched.update({
        "reviewer_mode": reviewer_mode,
        "repo_ingestion": repo_ingestion(zip_bytes, repo_url=repo_url, ref=ref),
        "dependency_risk": dep,
        "build_test_evidence": build,
        "workflow_graph": workflow,
        "pr_comments": pr_comments[:250],
        "tier_counts": tier_counts(pr_comments),
        "evidence_bundle": evidence_bundle(pr_comments, workflow, build),
        "remediation_board": build_remediation_board(pr_comments),
        "final_verdict": verdict,
        "buyer_ready_statement": buyer_statement(verdict, pr_comments, len(workflow.get("broken_edges") or [])),
        "false_positive_policy": false_positive_policy(),
    })
    return enriched


def refresh_review_indexes(results: Dict[str, Any]) -> Dict[str, Any]:
    modules = {"code_audit": results}
    if results.get("dependency_risk"):
        modules["dependency_risk"] = results["dependency_risk"]
    if isinstance(results.get("sast"), dict):
        modules["sast"] = results["sast"]
    pr_comments = build_pr_comments(modules)
    workflow = results.get("workflow_graph") or {"broken_edges": []}
    build = results.get("build_test_evidence") or {"warnings": []}
    verdict = final_verdict(pr_comments, workflow.get("broken_edges") or [], build.get("warnings") or [])
    results["pr_comments"] = pr_comments[:250]
    results["tier_counts"] = tier_counts(pr_comments)
    results["remediation_board"] = build_remediation_board(pr_comments)
    results["counts_by_severity"] = dict(Counter(c["severity"] for c in pr_comments))
    results["final_verdict"] = verdict
    results["buyer_ready_statement"] = buyer_statement(verdict, pr_comments, len(workflow.get("broken_edges") or []))
    results["evidence_bundle"] = evidence_bundle(pr_comments, workflow, build)
    return results


def tier_counts(pr_comments: List[Dict[str, Any]]) -> Dict[str, Dict[str, int]]:
    """{"confirmed": {"high": 2, ...}, "needs_review": {...}} over shown comments."""
    out: Dict[str, Dict[str, int]] = {"confirmed": {}, "needs_review": {}}
    for c in pr_comments:
        tier = c.get("confidence") if c.get("confidence") in out else "needs_review"
        out[tier][c["severity"]] = out[tier].get(c["severity"], 0) + 1
    return out


def build_unified_review(
    *,
    repo_id: str,
    repo_filename: str,
    resolved_ref: str,
    reviewer_mode: str,
    modules: Dict[str, Any],
    zip_bytes: bytes,
) -> Dict[str, Any]:
    dependency = dependency_risk(zip_bytes)
    review_modules = {**modules, "dependency_risk": dependency}
    pr_comments = build_pr_comments(review_modules)
    build = build_test_evidence(zip_bytes)
    workflow = build_workflow_graph(review_modules, zip_bytes)
    counts = Counter(c["severity"] for c in pr_comments)
    verdict = final_verdict(pr_comments, workflow.get("broken_edges") or [], build.get("warnings") or [])
    return {
        "repo": repo_id,
        "filename": repo_filename,
        "resolved_ref": resolved_ref,
        "reviewer_mode": reviewer_mode,
        "repo_ingestion": repo_ingestion(zip_bytes, repo_url=repo_id, ref=resolved_ref),
        "dependency_risk": dependency,
        "final_verdict": verdict,
        "buyer_ready_statement": buyer_statement(verdict, pr_comments, len(workflow.get("broken_edges") or [])),
        "counts_by_severity": dict(counts),
        "tier_counts": tier_counts(pr_comments),
        "module_summaries": module_summaries(review_modules),
        "pr_comments": pr_comments[:250],
        "findings": pr_comments[:250],
        "workflow_graph": workflow,
        "build_test_evidence": build,
        "evidence_bundle": evidence_bundle(pr_comments, workflow, build),
        "remediation_board": build_remediation_board(pr_comments),
        "false_positive_policy": false_positive_policy(),
        "modules": review_modules,
    }


def repo_ingestion(zip_bytes: bytes, *, repo_url: Optional[str], ref: Optional[str]) -> Dict[str, Any]:
    names, _texts = read_repo_text(zip_bytes)
    manifests = [n for n in names if is_manifest(n) or is_ci(n)]
    languages = Counter(PurePosixPath(n).suffix.lower().lstrip(".") or "other" for n in names)
    return {
        "repo_url": repo_url,
        "ref": ref,
        "files_seen": len(names),
        "monorepo_candidates": monorepo_candidates(names),
        "manifests_detected": manifests[:120],
        "language_extensions": dict(languages.most_common(20)),
        # Observed from the archive itself, not a capability claim.
        "git_history_included": any(n.startswith(".git/") or "/.git/" in n for n in names),
    }


def dependency_risk(zip_bytes: bytes) -> Dict[str, Any]:
    _names, texts = read_repo_text(zip_bytes)
    findings: List[Dict[str, Any]] = []
    packages: List[Dict[str, Any]] = []
    package_jsons = {p: t for p, t in texts.items() if p.endswith("package.json") and "node_modules/" not in p}
    lockfiles = {p for p in texts if p.endswith(("package-lock.json", "pnpm-lock.yaml", "yarn.lock"))}
    npm_locked = {p: npm_lock_versions(t) for p, t in texts.items() if p.endswith("package-lock.json")}
    for path, text in package_jsons.items():
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            findings.append(dep_item(path, 1, "medium", "package_json_parse_error", "package.json could not be parsed", "Fix JSON syntax so dependency review can run.", tier="confirmed"))
            continue
        deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        lock_path = str(PurePosixPath(path).parent / "package-lock.json").lstrip("./") if str(PurePosixPath(path).parent) != "." else "package-lock.json"
        locked = npm_locked.get(lock_path, {})
        for dep, version in deps.items():
            # Only an installed (lockfile) version or an exact pin identifies
            # what actually ships; a range like ^1.2.0 does not.
            resolved = locked.get(dep)
            spec = str(version).strip()
            exact = resolved or (spec if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.]+)?", spec) else "")
            packages.append({
                "ecosystem": "npm", "name": dep, "version": exact or clean_version(spec), "source": lock_path if resolved else path,
                "version_exact": bool(exact),
            })
        if deps and not any(lock_near(path, lock) for lock in lockfiles):
            findings.append(dep_item(path, 1, "medium", "missing_node_lockfile", "Node dependencies present but no nearby lockfile was detected", "Commit a lockfile and make CI install with frozen/ci mode."))
        for dep, version in deps.items():
            if str(version).strip() in {"*", "latest"} or str(version).startswith((">", ">=", "file:", "link:")):
                findings.append(dep_item(path, line_of(text, dep), "medium", "unpinned_node_dependency", f"{dep} uses loose version '{version}'", "Pin dependency ranges and use automated updates."))
    for path, text in texts.items():
        if path.endswith("requirements.txt"):
            for idx, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "-")):
                    continue  # comments and pip options (-r, -e, --index-url)
                if "==" not in stripped and " @ " not in stripped:
                    findings.append(dep_item(path, idx, "low", "unpinned_python_dependency", f"Python dependency is not exactly pinned: {stripped[:80]}", "Pin production dependencies and review transitive lock strategy."))
                name, version = parse_python_requirement(stripped)
                if name:
                    packages.append({
                        "ecosystem": "PyPI", "name": name, "version": version, "source": path,
                        "version_exact": "==" in stripped.split(";", 1)[0] and "*" not in version,
                    })
        elif path.endswith("pom.xml") and "<version>" not in text:
            findings.append(dep_item(path, 1, "low", "pom_without_versions", "pom.xml has no explicit dependency version markers in scanned content", "Verify dependency management is pinned through parent/BOM and CI."))
        elif path.endswith("pom.xml"):
            packages.extend(parse_maven_packages(path, text))
        if path.lower().endswith(("license", "license.txt", "license.md")):
            lower = text.lower()
            if any(name in lower for name in ("gpl", "agpl", "lgpl")):
                findings.append(dep_item(path, 1, "medium", "copyleft_license_detected", "Copyleft license text detected; buyer due diligence should confirm obligations", "Review license obligations and isolate/replace incompatible dependencies if needed."))
    return {
        "findings": findings[:150],
        "packages": packages[:500],
        "counts_by_severity": dict(Counter(f["severity"] for f in findings)),
        "osv": {"queried": False, "vulnerabilities": [], "error": ""},
    }


def build_test_evidence(zip_bytes: bytes) -> Dict[str, Any]:
    names, texts = read_repo_text(zip_bytes)
    manifests = [n for n in names if is_manifest(n) or is_ci(n)]
    tests = [n for n in names if is_test_path(n)]
    warnings: List[str] = []
    commands: Dict[str, List[str]] = {"build": [], "test": [], "lint": [], "typecheck": []}
    for path, text in texts.items():
        if path.endswith("package.json"):
            try:
                scripts = (json.loads(text).get("scripts") or {})
            except json.JSONDecodeError:
                scripts = {}
            for key in commands:
                if scripts.get(key):
                    commands[key].append(f"{path}: npm run {key}")
            if scripts and not scripts.get("test"):
                warnings.append(f"{path} has scripts but no test script")
        if is_ci(path):
            lower = text.lower()
            if "test" not in lower:
                warnings.append(f"{path} exists but no obvious test step was detected")
            if "docker build" in lower:
                commands["build"].append(f"{path}: docker build")
    if not tests:
        warnings.append("No test files were detected in the repository snapshot")
    if not any(is_ci(n) for n in names):
        warnings.append("No CI workflow file was detected")
    if any(n.endswith("Dockerfile") for n in names) and not commands["build"]:
        warnings.append("Dockerfile present but no CI/docker build evidence was detected")
    if any(n.endswith(".env.example") for n in names) and not any("DATABASE_URL" in t or "SECRET" in t or "API" in t for t in texts.values()):
        warnings.append(".env.example exists but important runtime variables were not obvious")
    return {"manifests": manifests[:120], "test_files_detected": tests[:120], "commands": commands, "warnings": sorted(set(warnings))}


def build_workflow_graph(modules: Dict[str, Any], zip_bytes: bytes) -> Dict[str, Any]:
    names, texts = read_repo_text(zip_bytes)
    routes = detect_routes(texts)
    authz = detect_auth_business_controls(texts)
    services = [n for n in names if "service" in n.lower()][:50]
    repos = [n for n in names if any(x in n.lower() for x in ("repository", "/repo", "dao", "model", "prisma", "schema"))][:50]
    dbs = [n for n in names if any(x in n.lower() for x in ("migration", "schema.sql", "database", "prisma/schema"))][:50]
    edges: List[Dict[str, str]] = []
    if routes:
        edges.append({"from": "controller/api", "to": "service", "evidence": ", ".join([r["file"] for r in routes[:4]])})
    if services:
        edges.append({"from": "service", "to": "repository/model", "evidence": ", ".join(services[:4])})
    if repos or dbs:
        edges.append({"from": "repository/model", "to": "database/schema", "evidence": ", ".join((repos + dbs)[:4])})
    broken = []
    for item in module_items("code_audit", modules.get("code_audit", {})):
        if item.get("category") == "workflow_gap" and item.get("confidence_tier") != "suppressed":
            broken.append({
                "file": str(item.get("file") or ""),
                "line": int(item.get("line") or 0) if str(item.get("line") or "0").isdigit() else 0,
                "issue": str(item.get("description") or ""),
                "evidence": str(item.get("snippet") or ""),
                "verdict": "Workflow evidence needs verification",
                "confidence": "needs_review",
            })
    # Guard checks are evaluated against the route's own file and the files
    # it imports by name - not against the whole repository, where a single
    # unrelated occurrence of "authorize" would hide a real gap.
    for route in routes:
        scope = route_scope_text(route["file"], texts)
        if route["kind"] == "authorization" and not has_any(scope, ADMIN_GUARD_MARKERS):
            broken.append({
                "file": route["file"],
                "line": route["line"],
                "issue": "Admin/role route has no authorization guard in its file or the modules it imports",
                "evidence": route["snippet"],
                "verdict": "Authorization guard needs verification",
                "confidence": "needs_review",
            })
        if route["kind"] == "login" and not has_any(scope, LOGIN_CHECK_MARKERS):
            broken.append({
                "file": route["file"],
                "line": route["line"],
                "issue": "Login route has no password-hash or user-lookup call in its file or the modules it imports",
                "evidence": route["snippet"],
                "verdict": "Authentication path needs verification",
                "confidence": "needs_review",
            })
    return {"observed_edges": edges, "broken_edges": broken[:80], "routes": routes[:80], "auth_business_controls": authz}


def build_pr_comments(modules: Dict[str, Any]) -> List[Dict[str, Any]]:
    comments: List[Dict[str, Any]] = []
    seen = set()
    for module, result in modules.items():
        for item in module_items(module, result):
            comment = pr_comment(module, item)
            if not comment:
                continue
            key = (comment["module"], comment["file"], comment["line"], comment["issue"][:120])
            if key in seen:
                continue
            seen.add(key)
            comments.append(comment)
    comments.sort(key=lambda c: (SEVERITY_ORDER.get(c["severity"], 9), 1 if c.get("suppression") else 0, c["file"], c["line"]))
    for idx, comment in enumerate(comments, start=1):
        comment["evidence_id"] = f"E-{idx:04d}"
    return comments


def evidence_bundle(pr_comments: List[Dict[str, Any]], workflow: Dict[str, Any], build: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "schema_version": "deep-review-evidence-v1",
        "strict_rules": [
            "Only evidence_id-backed findings may be promoted.",
            "Test/docs/examples/fixtures are low priority unless exploitable production paths are shown.",
            "Reviewer output must preserve file, line, snippet, impact, fix, confidence, and evidence source.",
        ],
        "top_evidence": pr_comments[:60],
        "workflow_gaps": (workflow.get("broken_edges") or [])[:40],
        "build_test_warnings": build.get("warnings") or [],
    }


def false_positive_policy() -> Dict[str, Any]:
    """Describes rules this module actually enforces (see pr_comment/final_verdict)."""
    return {
        "keyword_only_signals_suppressed": True,
        "suppressed_findings_excluded_from_report": True,
        "only_confirmed_findings_block_verdict": True,
        "test_docs_examples_never_confirmed": True,
        "duplicate_findings_merged": True,
        "info_unknown_excluded_from_final_verdict": True,
    }


VERDICT_BLOCKED = "Not production ready"
VERDICT_REVIEW = "Needs remediation"
VERDICT_UNPROVEN = "No proven issues - review pending"
VERDICT_CLEAR = "No blocking issues found"


def final_verdict(pr_comments: List[Dict[str, Any]], broken_edges: List[Dict[str, Any]], warnings: List[str]) -> str:
    """
    Only *confirmed* (proven) findings decide that something must be fixed:
    high/critical ones block, lower ones need remediation. Unconfirmed signals,
    workflow heuristics and build warnings only leave the review pending.
    """
    confirmed = [c for c in pr_comments if c.get("confidence") == "confirmed"]
    if any(c.get("severity") in {"critical", "high"} for c in confirmed):
        return VERDICT_BLOCKED
    if confirmed:
        return VERDICT_REVIEW
    if pr_comments or broken_edges or warnings:
        return VERDICT_UNPROVEN
    return VERDICT_CLEAR


def buyer_statement(verdict: str, pr_comments: List[Dict[str, Any]], workflow_gaps: int) -> str:
    confirmed_high = sum(1 for c in pr_comments if c.get("confidence") == "confirmed" and c.get("severity") in {"critical", "high"})
    needs_review = sum(1 for c in pr_comments if c.get("confidence") != "confirmed")
    if verdict == VERDICT_CLEAR:
        return "No confirmed issues and no open review items were found by this static review. Runtime testing and normal deployment gates still apply."
    if verdict in {VERDICT_REVIEW, VERDICT_UNPROVEN}:
        confirmed = len(pr_comments) - needs_review
        lead = (f"{confirmed} confirmed lower-severity issue(s) should be fixed; no confirmed blocking issue."
                if confirmed else "No issue was proven by this static review, which does not show there is none.")
        return (
            f"{lead} {needs_review} item(s) need a reviewer decision"
            + (f" and {workflow_gaps} workflow item(s) need verification" if workflow_gaps else "")
            + "."
        )
    return (
        f"{confirmed_high} confirmed high/critical issue(s) must be fixed before release"
        + (f"; {needs_review} further item(s) need review" if needs_review else "")
        + "."
    )


def module_summaries(modules: Dict[str, Any]) -> Dict[str, Any]:
    return {
        name: {
            "summary": result.get("summary"),
            "counts_by_severity": result.get("counts_by_severity"),
            "risk_score": result.get("risk_score") or result.get("honesty_score"),
            "risk_band": result.get("risk_band") or result.get("honesty_band"),
        }
        for name, result in modules.items()
    }


def module_items(module: str, result: Dict[str, Any]) -> List[Dict[str, Any]]:
    if module == "container":
        out: List[Dict[str, Any]] = []
        for scan in result.get("scans") or []:
            for key in ("dockerfile_findings", "k8s_findings", "image_findings"):
                for item in scan.get(key) or []:
                    copied = dict(item)
                    copied.setdefault("source_file", scan.get("source_file"))
                    out.append(copied)
        return out
    if module == "cspm":
        out: List[Dict[str, Any]] = []
        for scan in result.get("scans") or []:
            out.extend(scan.get("findings") or [])
        return out
    if module == "dependency_risk":
        return result.get("findings") or []
    if module == "code_audit":
        return result.get("evidence_cards") or result.get("findings") or []
    return result.get("findings") or []


def pr_comment(module: str, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    file_path = str(item.get("file") or item.get("path") or item.get("source_file") or item.get("source_layer") or "")
    severity = str(item.get("severity") or "medium").lower()
    if severity in {"info", "unknown"}:
        return None
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    confidence = evidence.get("confidence") if isinstance(evidence.get("confidence"), dict) else {}
    tier = str(item.get("confidence_tier") or confidence.get("tier") or "").lower()
    if tier not in {"confirmed", "needs_review", "suppressed"}:
        # Modules that do not triage their own output are never auto-confirmed.
        tier = "needs_review"
    if tier == "suppressed":
        return None
    low_signal = is_low_signal_path(file_path)
    if low_signal:
        if severity in {"low", "medium"}:
            return None
        # A high/critical hit in a test/docs/example/mock/fixture path is
        # almost always a deliberately-planted fixture (fake key, sample
        # payload), not a production risk. Never confirm it, and cap its
        # severity to "low" so it cannot drive the blocking verdict or the CI
        # gate - it still appears in the report for transparency.
        severity = "low"
        tier = "needs_review"
    line = int(item.get("line") or 0) if str(item.get("line") or "0").isdigit() else 0
    return {
        "module": module,
        "file": file_path or "repository",
        "line": line,
        "severity": severity,
        "confidence": tier,
        "category": str(item.get("category") or item.get("ecosystem") or ""),
        "rule_id": str(item.get("rule_id") or item.get("vulnerability_id") or ""),
        "cwe": str(item.get("cwe") or ""),
        "engine": str(item.get("engine") or ""),
        # Source -> sink steps when a dataflow engine proved the path.
        "dataflow_steps": (item.get("dataflow_steps") or [])[:20],
        # Other engines/rules that reported the same issue (merged duplicates).
        "corroborated_by": (item.get("corroborated_by") or [])[:10],
        "issue": str(item.get("description") or item.get("summary") or item.get("rule_id") or "Evidence-backed issue")[:700],
        "snippet": str(item.get("snippet") or item.get("redacted_snippet") or "")[:900],
        "impact": impact(module, item),
        "fix_suggestion": fix(module, item),
        "evidence_source": f"{module}:{item.get('rule_id') or item.get('vulnerability_id') or item.get('category') or 'scanner'}",
        "suppression": "deprioritized test/docs/example path" if low_signal else "",
        "confidence_score": confidence_score(tier, item),
        "confidence_reason": confidence_reason(tier, item, low_signal),
        "patch_suggestion": patch_suggestion(module, item),
        "before_snippet": str(item.get("snippet") or item.get("redacted_snippet") or "")[:700],
        "after_snippet": after_snippet(module, item),
        "test_suggestion": test_suggestion(module, item),
        "auto_fix": auto_fixability(module, item),
        "remediation_status": "Open",
    }


def _report_kind(module: str, item: Dict[str, Any]) -> str:
    """Pick the impact/fix wording bucket by the finding's actual nature, not
    just the module that produced it: a hardcoded-credential finding routed
    through the SAST engine must get secret (rotate) guidance, not the generic
    SAST "validate input" text."""
    cat = str(item.get("category") or "").lower()
    rid = str(item.get("rule_id") or "").lower()
    if "credential" in cat or "secret" in cat or "credential" in rid or "secret" in rid or "api_key" in rid:
        return "secrets"
    return module


def impact(module: str, item: Dict[str, Any]) -> str:
    """Build a specific, specialist-grade impact statement for one finding.

    Composition: (1) what the weakness is and its concrete attacker/business
    consequence - CWE-driven when a CWE is known, else a per-kind sentence;
    (2) a reachability/confidence frame; (3) a severity frame. An engine that
    already supplied its own `evidence.impact` always wins.
    """
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    if evidence.get("impact"):
        return str(evidence["impact"])
    kind = _report_kind(module, item)
    severity = str(item.get("severity") or "medium").lower()
    tier = str(item.get("confidence_tier") or "").lower()
    cwe = _normalize_cwe(item.get("cwe"))

    parts: List[str] = []
    name_consequence = _CWE_IMPACT.get(cwe)
    if name_consequence:
        name, consequence = name_consequence
        parts.append(f"{name} ({cwe}) — {consequence}.")
    else:
        parts.append(_KIND_IMPACT.get(kind, "Evidence indicates a production-readiness risk."))

    if kind in {"sast", "code_audit"}:
        if tier == "confirmed" and item.get("dataflow_steps"):
            parts.append("The scanner traced a data-flow path from external input to this sink; "
                         "exploitability was not tested at runtime.")
        elif tier == "confirmed":
            parts.append("The evidence is in the code itself; no input data-flow path or runtime exploit is claimed.")
        else:
            parts.append("Reachability from attacker-controlled input is not yet proven — confirm exploitability before relying on it.")
    elif kind == "secrets" and tier == "confirmed":
        parts.append("The value matches a real credential shape, not a placeholder.")

    sev_frame = _SEVERITY_IMPACT.get(severity)
    if sev_frame:
        parts.append(sev_frame)
    return " ".join(p for p in parts if p).strip()


def fix(module: str, item: Dict[str, Any]) -> str:
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    if evidence.get("fix_direction"):
        return str(evidence["fix_direction"])
    cwe = _normalize_cwe(item.get("cwe"))
    if cwe in _CWE_FIX:
        return _CWE_FIX[cwe]
    kind = _report_kind(module, item)
    return {
        "secrets": "Revoke/rotate the credential, remove it from history, and move it to a secret manager.",
        "sast": "Validate input, use safe APIs, and add a focused regression test around this path.",
        "container": "Harden the manifest/Dockerfile and pin or restrict the affected setting.",
        "cspm": "Change the IaC resource to least privilege/private/encrypted/logged defaults and re-plan.",
        "dependency_risk": "Pin dependency resolution and enforce it in CI.",
        "code_audit": "Replace mock/stub logic with real wired implementation and prove it through tests/build evidence.",
    }.get(kind, "Remediate the exact evidence-backed issue and add verification.")


def read_repo_text(zip_bytes: bytes, max_file_bytes: int = 250_000) -> Tuple[List[str], Dict[str, str]]:
    names: List[str] = []
    texts: Dict[str, str] = {}
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/")
            if ".." in PurePosixPath(name).parts:
                continue
            names.append(name)
            lower = name.lower()
            if info.file_size <= max_file_bytes and (is_manifest(name) or is_ci(name) or lower.endswith((".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".cs", ".php", ".rb", ".sql", ".yml", ".yaml"))):
                try:
                    texts[name] = zf.read(info).decode("utf-8", errors="ignore")
                except Exception:  # noqa: BLE001
                    continue
    return names, texts


def build_remediation_board(pr_comments: List[Dict[str, Any]]) -> Dict[str, Any]:
    columns = {"Open": [], "Accepted Risk": [], "Fixed": [], "False Positive": [], "Needs Evidence": []}
    for item in pr_comments[:250]:
        status = "Needs Evidence" if item.get("confidence") in {"needs_review", "low"} else "Open"
        if item.get("suppression"):
            status = "Needs Evidence"
        card = {
            "evidence_id": item.get("evidence_id"),
            "file": item.get("file"),
            "line": item.get("line"),
            "severity": item.get("severity"),
            "issue": item.get("issue"),
            "fix": item.get("fix_suggestion"),
            "owner": "",
            "due_date": "",
            "status": status,
        }
        columns[status].append(card)
    return {"columns": columns, "counts": {k: len(v) for k, v in columns.items()}}


def to_sarif(results: Dict[str, Any]) -> Dict[str, Any]:
    comments = results.get("pr_comments") or results.get("findings") or []
    rules: Dict[str, Dict[str, Any]] = {}
    sarif_results = []
    for item in comments:
        rule_id = str(item.get("rule_id") or item.get("evidence_source") or item.get("category") or "deep-review")
        rules.setdefault(rule_id, {
            "id": rule_id,
            "shortDescription": {"text": rule_id},
            "fullDescription": {"text": str(item.get("issue") or "")[:1000]},
            "help": {"text": str(item.get("fix_suggestion") or item.get("fix") or "")[:1000]},
        })
        sarif_results.append({
            "ruleId": rule_id,
            "level": sarif_level(str(item.get("severity") or "")),
            "message": {"text": str(item.get("issue") or "")[:1000]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(item.get("file") or "repository")},
                    "region": {"startLine": int(item.get("line") or 1) or 1},
                }
            }],
            "properties": {
                "evidence_id": item.get("evidence_id"),
                "confidence": item.get("confidence"),
                "impact": item.get("impact"),
                "fix": item.get("fix_suggestion") or item.get("fix"),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Anaveshak Deep Repo Review", "informationUri": "http://localhost:3000/repo-review", "rules": list(rules.values())}},
            "results": sarif_results,
        }],
    }


def ci_gate(results: Dict[str, Any], *, fail_on: str = "high", max_allowed: int = 0) -> Dict[str, Any]:
    order = SEVERITY_ORDER
    threshold = order.get(fail_on, order["high"])
    comments = results.get("pr_comments") or []
    at_threshold = [c for c in comments if order.get(str(c.get("severity") or "unknown"), 99) <= threshold]
    # Only confirmed evidence can fail a build; unconfirmed items are reported, not enforced.
    blocking = [c for c in at_threshold if c.get("confidence") == "confirmed"]
    review_items = [c for c in at_threshold if c.get("confidence") != "confirmed"]
    passed = len(blocking) <= max_allowed
    return {
        "passed": passed,
        "fail_on": fail_on,
        "max_allowed": max_allowed,
        "blocking_count": len(blocking),
        "blocking_findings": blocking[:50],
        "needs_review_count": len(review_items),
        "verdict": "pass" if passed else "fail",
        "summary": "CI gate passed" if passed else f"CI gate failed with {len(blocking)} blocking finding(s)",
    }


def detect_routes(texts: Dict[str, str]) -> List[Dict[str, Any]]:
    routes: List[Dict[str, Any]] = []
    route_patterns = [
        re.compile(r"(?:app|router)\.(get|post|put|patch|delete)\(['\"]([^'\"]+)"),
        re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(['\"]?([^'\"\)]*)"),
        re.compile(r"@(app|router)\.(get|post|put|patch|delete)\(['\"]([^'\"]+)"),
        re.compile(r"(?:Route|HttpGet|HttpPost)\(['\"]([^'\"]*)"),
    ]
    for path, text in texts.items():
        if is_low_signal_path(path):
            continue
        lines = text.splitlines()
        for idx, line in enumerate(lines, start=1):
            if "route" not in path.lower() and "controller" not in path.lower() and "api" not in path.lower() and not any(m in line for m in ("@Get", "@Post", "router.", "app.")):
                continue
            for pattern in route_patterns:
                match = pattern.search(line)
                if not match:
                    continue
                endpoint = match.group(match.lastindex or 1)
                kind = route_kind(endpoint + " " + line)
                routes.append({"file": path, "line": idx, "endpoint": endpoint, "kind": kind, "snippet": line.strip()[:220]})
                break
    return routes


def detect_auth_business_controls(texts: Dict[str, str]) -> Dict[str, Any]:
    combined = "\n".join(f"{path}\n{text[:20000]}" for path, text in texts.items() if not is_low_signal_path(path)).lower()
    return {
        "login_db_checks": any(x in combined for x in ("check_password", "verify_password", "bcrypt", "password_hash", "user.find", "findone", "select * from users", "where email", "where username")),
        "payment_gateway_calls": any(x in combined for x in ("stripe.", "razorpay", "paypal", "checkout.sessions", "paymentintent", "orders.create", "invoice")),
        "admin_auth_guards": any(x in combined for x in ("require_permission", "authorize", "is_admin", "hasrole", "rolesallowed", "permission.", "admin_required", "authguard")),
        "mock_static_returns": any(x in combined for x in ("return mock", "mockdata", "dummydata", "todo:", "notimplemented", "coming soon")),
        # Keyword-only signals for SaaS-intake auto-discovery's auth_methods
        # suggestion (siorf/api/services/saas_intake_discovery_mapping.py).
        # Deliberately coarse - these are heuristic hints for a human to
        # confirm, not a reliable detector, so callers must always surface
        # them at low confidence with a caveat rather than as fact.
        "oauth2_signals": any(x in combined for x in ("oauth2", "oauth ", "authorization_code", "passport.authenticate", "client_credentials", "access_token")),
        "saml_sso_signals": any(x in combined for x in ("saml", "onelogin", "python3-saml", "samlresponse", "idp_metadata")),
        "oidc_signals": any(x in combined for x in ("openid", "oidc", "id_token", "openid-connect")),
        "mfa_signals": any(x in combined for x in ("totp", "webauthn", "two_factor", "2fa", "mfa_", "authenticator_app", "otp_code")),
    }


ADMIN_GUARD_MARKERS = (
    "require_permission", "requires_permission", "require_role", "admin_required", "is_admin", "hasrole",
    "hasanyrole", "rolesallowed", "preauthorize", "@secured", "authguard", "rolesguard", "permission_required",
    "login_required", "depends(get_current_admin", "isauthenticated", "permission_classes",
)
LOGIN_CHECK_MARKERS = (
    "check_password", "verify_password", "checkpw", "bcrypt.compare", "argon2", "password_hash", "passlib",
    "pbkdf2", "scrypt", "authenticate(", "passwordencoder", "matches(", "findone", "find_one", "get_user",
    "where email", "where username", "filter_by(email", "filter_by(username", "signinwithpassword",
)
_IMPORT_TARGET_RE = re.compile(r"""(?:from\s+([\w.]+)\s+import|import\s+([\w.]+)|require\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"])""")


def has_any(text: str, markers: Tuple[str, ...]) -> bool:
    return any(marker in text for marker in markers)


# (texts, len(texts), {stem: first path with that stem}) for the most recent `texts` mapping.
# Resolving each import by scanning every file with pathlib was O(routes x files) - ~15M
# PurePosixPath() parses and ~85s on a 4k-file repo; one index per mapping makes it O(files).
_STEM_INDEX: Optional[Tuple[Dict[str, str], int, Dict[str, str]]] = None


def _stem_index(texts: Dict[str, str]) -> Dict[str, str]:
    global _STEM_INDEX
    cached = _STEM_INDEX
    if cached is not None and cached[0] is texts and cached[1] == len(texts):
        return cached[2]
    index: Dict[str, str] = {}
    for path in texts:
        index.setdefault(PurePosixPath(path).stem, path)  # first match wins, as the old linear scan did
    _STEM_INDEX = (texts, len(texts), index)
    return index


def route_scope_text(route_file: str, texts: Dict[str, str]) -> str:
    """Lower-cased text of the route file plus repository files it imports."""
    own = texts.get(route_file, "")
    parts = [own]
    stems = _stem_index(texts)
    for match in _IMPORT_TARGET_RE.finditer(own):
        target = next((g for g in match.groups() if g), "")
        if not target:
            continue
        stem = target.replace(".", "/").lstrip("/").split("/")[-1] if not target.startswith(".") else target.split("/")[-1]
        stem = stem.lstrip(".")
        if not stem:
            continue
        hit = stems.get(stem)
        if hit is not None:
            parts.append(texts[hit][:50000])
    return "\n".join(parts).lower()


def route_kind(value: str) -> str:
    lower = value.lower()
    if any(x in lower for x in ("/login", "/signin", "/sign-in", "/authenticate")):
        return "login"
    if any(x in lower for x in ("payment", "checkout", "invoice", "billing")):
        return "payment"
    if any(x in lower for x in ("/admin", "/roles", "/permissions")):
        return "authorization"
    return "api"


def clean_version(value: str) -> str:
    return value.strip().lstrip("^~=> <")


def parse_python_requirement(value: str) -> Tuple[str, str]:
    base = value.split(";", 1)[0].strip()
    for sep in ("==", ">=", "<=", "~=", ">", "<"):
        if sep in base:
            name, version = base.split(sep, 1)
            return name.strip(), clean_version(version.split(",", 1)[0])
    return re.split(r"\s+", base, 1)[0].strip(), ""


def parse_maven_packages(path: str, text: str) -> List[Dict[str, Any]]:
    packages = []
    for block in re.findall(r"<dependency>(.*?)</dependency>", text, re.DOTALL | re.IGNORECASE):
        group = tag_value(block, "groupId")
        artifact = tag_value(block, "artifactId")
        version = tag_value(block, "version")
        if group and artifact:
            packages.append({
                "ecosystem": "Maven", "name": f"{group}:{artifact}", "version": version, "source": path,
                # ${property} or [1.0,2.0) ranges are not a resolved version.
                "version_exact": bool(version) and not any(ch in version for ch in "${[(,"),
            })
    return packages[:200]


def tag_value(text: str, tag: str) -> str:
    match = re.search(rf"<{tag}>\s*([^<]+)\s*</{tag}>", text, re.IGNORECASE)
    return match.group(1).strip() if match else ""


def confidence_score(tier: str, item: Dict[str, Any]) -> int:
    """Reported score follows the tier; having a file/line does not raise it."""
    explicit = item.get("confidence_score")
    if isinstance(explicit, (int, float)) and tier == item.get("confidence_tier"):
        return int(explicit)
    return 95 if tier == "confirmed" else 60


def confidence_reason(tier: str, item: Dict[str, Any], low_signal: bool) -> str:
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    strength = item.get("evidence_strength") or ""
    if tier == "confirmed":
        reason = "the referenced code/manifest itself demonstrates the issue"
    else:
        reason = "specific evidence found; a reviewer must confirm intent or reachability"
    if strength:
        reason += f" (detector evidence: {strength})"
    if evidence.get("reachability") == "not_analyzed":
        reason += "; reachability not analyzed"
    if low_signal:
        reason += "; located in a test/docs/example path"
    return reason


def patch_suggestion(module: str, item: Dict[str, Any]) -> str:
    if module == "secrets":
        return "Remove the literal secret, rotate it, rewrite Git history if exposed, and read the value from a secret manager/environment variable."
    if module == "dependency_risk":
        return "Pin the dependency or upgrade to the fixed version reported by advisory data, then enforce lockfile install in CI."
    if module == "code_audit" and item.get("category") == "workflow_gap":
        return "Wire the route/service to real persistence or external API and add an integration test proving the path."
    if module == "sast":
        return "Replace the unsafe call with a safe API, validate inputs, and add a regression test around attacker-controlled input."
    return "Apply the fix suggestion, commit a focused test, and rerun the deep review gate."


def after_snippet(module: str, item: Dict[str, Any]) -> str:
    if module == "secrets":
        return "const value = process.env.SECRET_NAME"
    if module == "dependency_risk":
        return "dependency==fixed.version  # pinned and reviewed"
    if module == "code_audit" and item.get("category") == "workflow_gap":
        return "return service.handle(request)  # service persists through repository/database and is covered by tests"
    return ""


def test_suggestion(module: str, item: Dict[str, Any]) -> str:
    if item.get("category") == "possible_orphaned_code":
        return "Remove it, then run the build, linter and tests to confirm nothing depended on it."
    if _report_kind(module, item) == "secrets":
        return "Add a secret-scanning CI gate and regression fixture proving no real credential pattern remains."
    if module == "code_audit":
        return "Add an integration test that exercises the route through service, repository, and database/API boundary."
    if module == "dependency_risk":
        return "Add CI job that installs with lockfile/frozen mode and runs dependency advisory checks."
    if module == "secrets":
        return "Add a secret-scanning CI gate and regression fixture proving no real credential pattern remains."
    return "Add a focused regression test that fails before the fix and passes after remediation."


def auto_fixability(module: str, item: Dict[str, Any]) -> str:
    if module == "dependency_risk":
        return "manual fix required"
    if module == "secrets":
        return "manual fix required"
    if module == "code_audit" and item.get("category") == "workflow_gap":
        return "manual fix required"
    return "can auto-fix only with project-specific context"


def sarif_level(severity: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning", "low": "note"}.get(severity.lower(), "none")


def monorepo_candidates(names: Iterable[str]) -> List[str]:
    roots = Counter()
    for name in names:
        parts = PurePosixPath(name).parts
        if len(parts) > 1 and parts[-1] in {"package.json", "pom.xml", "pyproject.toml", "requirements.txt"}:
            roots["/".join(parts[:-1])] += 1
    return [root for root, _ in roots.most_common(20)]


def dep_item(path: str, line: int, severity: str, rule_id: str, description: str, fix_direction: str,
             *, tier: str = "needs_review") -> Dict[str, Any]:
    return {
        "file": path, "line": line, "severity": severity, "rule_id": rule_id, "category": "dependency_risk",
        "description": description, "snippet": "", "evidence": {"fix_direction": fix_direction},
        "confidence_tier": tier, "confidence_score": 95 if tier == "confirmed" else 60,
    }


def npm_lock_versions(text: str) -> Dict[str, str]:
    """Top-level installed versions from package-lock.json (lockfileVersion 1, 2 and 3)."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return {}
    out: Dict[str, str] = {}
    for key, meta in (data.get("packages") or {}).items():
        # Only direct installs: "node_modules/<name>" or "node_modules/@scope/<name>".
        if not key.startswith("node_modules/") or "/node_modules/" in key[len("node_modules/"):]:
            continue
        if isinstance(meta, dict) and meta.get("version"):
            out[key[len("node_modules/"):]] = str(meta["version"])
    for name, meta in (data.get("dependencies") or {}).items():
        if name not in out and isinstance(meta, dict) and meta.get("version"):
            out[name] = str(meta["version"])
    return out


def line_of(text: str, needle: str) -> int:
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    return 1


def lock_near(package_path: str, lock_path: str) -> bool:
    return str(PurePosixPath(package_path).parent) == str(PurePosixPath(lock_path).parent)


def is_manifest(path: str) -> bool:
    lower = path.lower()
    base = lower.rsplit("/", 1)[-1]
    return base in {m.lower() for m in MANIFEST_NAMES} or base.endswith((".dockerfile", ".env.example"))


def is_ci(path: str) -> bool:
    lower = path.lower()
    return any(marker.lower() in lower for marker in CI_MARKERS) or lower.endswith(("jenkinsfile", "azure-pipelines.yml"))


def is_test_path(path: str) -> bool:
    from siorf.code_audit.paths import TEST, path_kind

    lower = path.lower().replace("\\", "/")
    # "/" prefix: tree-walker paths are relative ("tests/x.py"), so a bare
    # "/tests/" substring test never matched top-level directories.
    if any(part in "/" + lower for part in ("/test/", "/tests/", "/testdata/", "__tests__", "/testing/", "pytest")):
        return True
    return path_kind(lower) == TEST or bool(_LOW_SIGNAL_FILE_RE.search(lower))


def is_low_signal_path(path: str) -> bool:
    from siorf.code_audit.paths import PRODUCTION, path_kind

    lower = path.lower().replace("\\", "/")
    if any(part in "/" + lower for part in LOW_SIGNAL_PARTS):
        return True
    return path_kind(lower) != PRODUCTION or bool(_LOW_SIGNAL_FILE_RE.search(lower))
