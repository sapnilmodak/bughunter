"""Optional CodeQL adapter for SIORF SAST.

Mirrors the ``semgrep_adapter`` contract: builds a CodeQL database per detected
language, runs the security query suite and normalizes the SARIF results into the
SIORF SAST finding shape. It never raises; every detected language ends up in
``analysed`` or in ``not_analysed`` with the reason.

Building a database for a compiled language runs the scanned project's own build
(Makefile, Gradle, Maven, MSBuild ...), i.e. arbitrary code. This process therefore
never does that: C/C++, Java, C# and Go are analysed only by the isolated
``codeql-runner`` container (siorf/sandbox_runner, docs/sandbox-runners.md), reached
through the exchange directory in ``SIORF_SANDBOX_CODEQL_DIR``. Without it, only
Python, JavaScript/TypeScript and Ruby (extracted without a build) run here.

Whatever the runner returns is untrusted: size-capped by the protocol and sanitised
here. SARIF parsing (``parse_codeql_sarif``) is a pure function with no dependency
on the CLI, so it is unit-testable on any platform.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Union

from siorf.sandbox_runner import protocol
from siorf.sandbox_runner.archive import safe_extract
from siorf.sandbox_runner.resources import codeql_ram_mb, codeql_threads
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# File-suffix -> CodeQL language identifier.
_LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".tsx": "javascript",  # CodeQL analyzes TS under "javascript"
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".cs": "csharp",
    ".c": "cpp", ".h": "cpp", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
    ".kt": "kotlin",
    ".swift": "swift",
}
_UNSUPPORTED = {
    "kotlin": "Kotlin is not analysed on its own (CodeQL needs a successful Gradle/Maven Kotlin build)",
    "swift": "CodeQL analyses Swift on macOS only",
}

# CodeQL SARIF "level" -> SIORF severity. security-severity (CVSS) refines it.
_LEVEL_TO_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}

_EXCLUDE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

# Extracted with --build-mode=none: nothing from the scanned project is executed,
# so these may also be analysed in the API process.
_NO_BUILD_LANGUAGES = frozenset({"python", "javascript", "ruby"})
RUNNER_DIR_ENV = "SIORF_SANDBOX_CODEQL_DIR"
_SKIP_REASON = (
    "skipped: CodeQL would have to run this project's own build, which executes uploaded code, "
    "so it only runs in the isolated codeql-runner"
)
# The CodeQL process (and anything it starts) sees no server secrets.
_ENV_PASSTHROUGH = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "JAVA_HOME")

_MAX_UPLOAD_BYTES = 400 * 1024 * 1024
_MAX_SARIF_BYTES = 64 * 1024 * 1024
_MAX_FINDINGS_PER_LANGUAGE = 5000
_MIN_LANGUAGE_SECONDS = 60.0
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩]")


def _codeql_env(home: Path) -> Dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_PASSTHROUGH if k in os.environ}
    env["HOME"] = str(home)
    return env


def codeql_available() -> Dict[str, Any]:
    """Probe whether the CodeQL CLI can be invoked."""
    binary = shutil.which("codeql")
    if not binary:
        return {"available": False, "reason": "codeql CLI not found on PATH"}
    try:
        probe = subprocess.run(
            [binary, "version", "--format=terse"],
            capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "reason": f"codeql not runnable: {exc}"}
    if probe.returncode != 0:
        return {"available": False, "reason": f"codeql version exited {probe.returncode}"}
    return {"available": True, "binary": binary, "version": (probe.stdout or "").strip()}


def _count_languages(paths) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for path in paths:
        if any(part in _EXCLUDE_DIRS for part in path.parts[:-1]):
            continue
        lang = _LANGUAGE_BY_SUFFIX.get(path.suffix.lower())
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    return counts


def _detect_languages(root: Path) -> Dict[str, int]:
    return _count_languages(PurePosixPath(p.relative_to(root).as_posix()) for p in root.rglob("*") if p.is_file())


def _cwe_from_tags(tags: List[str]) -> str:
    for tag in tags:
        # CodeQL tags look like "external/cwe/cwe-089".
        low = tag.lower()
        if "cwe-" in low:
            num = low.split("cwe-", 1)[1].strip("/")
            if num.isdigit():
                return f"CWE-{int(num)}"
    return ""


def _severity_from_rule(rule: Dict[str, Any], default_level: str) -> str:
    props = (rule or {}).get("properties") or {}
    sev = props.get("security-severity")
    if sev is not None:
        try:
            score = float(sev)
        except (TypeError, ValueError):
            score = None
        if score is not None:
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            return "low"
    return _LEVEL_TO_SEVERITY.get(default_level, "medium")


def parse_codeql_sarif(sarif: Dict[str, Any], scan_root: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Normalize a CodeQL SARIF document into SIORF SAST finding dicts."""
    findings: List[Dict[str, Any]] = []
    for run in sarif.get("runs") or []:
        driver = ((run.get("tool") or {}).get("driver")) or {}
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_by_id[rule["id"]] = rule
        for res in run.get("results") or []:
            rule_id = res.get("ruleId") or "codeql"
            rule = rules_by_id.get(rule_id, {})
            level = res.get("level") or "warning"
            tags = ((rule.get("properties") or {}).get("tags")) or []
            message = ((res.get("message") or {}).get("text")) or rule_id
            # First physical location.
            file_path, line, snippet = "", 0, ""
            locs = res.get("locations") or []
            if locs:
                phys = (locs[0].get("physicalLocation")) or {}
                art = (phys.get("artifactLocation")) or {}
                file_path = art.get("uri") or ""
                region = phys.get("region") or {}
                line = int(region.get("startLine") or 0)
                snippet = ((region.get("snippet") or {}).get("text")) or ""
            # path-problem queries attach codeFlows: a concrete source->sink
            # path through the program. Its presence is what separates a
            # proven taint flow from a "this API is used here" result.
            code_flows = res.get("codeFlows") or []
            flow_steps: List[Dict[str, Any]] = []
            if code_flows:
                for tf in (code_flows[0].get("threadFlows") or [])[:1]:
                    for step in (tf.get("locations") or [])[:20]:
                        sphys = ((step.get("location") or {}).get("physicalLocation")) or {}
                        flow_steps.append({
                            "file": ((sphys.get("artifactLocation") or {}).get("uri")) or "",
                            "line": int(((sphys.get("region") or {}).get("startLine")) or 0),
                            "message": (((step.get("location") or {}).get("message")) or {}).get("text") or "",
                        })
            props = rule.get("properties") or {}
            findings.append({
                "rule_id": rule_id,
                "cwe": _cwe_from_tags(tags),
                "category": "codeql",
                "file": file_path,
                "line": line,
                "language": "",
                "severity": _severity_from_rule(rule, level),
                "description": message,
                "snippet": snippet[:200],
                "confidence": "high",
                "engine": "codeql",
                "has_dataflow_path": bool(code_flows),
                "dataflow_steps": flow_steps,
                "precision": str(props.get("precision") or ""),
                "problem_kind": str(props.get("kind") or ""),
            })
    return findings


# ------------------------------------------------------------- untrusted output

def _text(value: Any, limit: int) -> str:
    return _CONTROL.sub(" ", str(value or ""))[:limit]


def _relative_path(value: Any) -> str:
    """A path inside the uploaded tree, or "" for anything else (absolute, URL, traversal)."""
    path = _text(value, 1000).replace("\\", "/")
    if not path or path.startswith("/") or ":" in path.split("/", 1)[0] or ".." in path.split("/"):
        return ""
    return path


def _sanitise_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    clean = []
    for finding in findings[:_MAX_FINDINGS_PER_LANGUAGE]:
        severity = finding.get("severity")
        clean.append({
            "rule_id": _text(finding.get("rule_id"), 200),
            "cwe": _text(finding.get("cwe"), 20),
            "category": "codeql",
            "file": _relative_path(finding.get("file")),
            "line": min(max(int(finding.get("line") or 0), 0), 10_000_000),
            "language": "",
            "severity": severity if severity in ("critical", "high", "medium", "low", "info") else "medium",
            "description": _text(finding.get("description"), 2000),
            "snippet": _text(finding.get("snippet"), 200),
            "confidence": "high",
            "engine": "codeql",
            "has_dataflow_path": bool(finding.get("has_dataflow_path")),
            "dataflow_steps": [
                {"file": _relative_path(step.get("file")), "line": min(max(int(step.get("line") or 0), 0), 10_000_000),
                 "message": _text(step.get("message"), 500)}
                for step in (finding.get("dataflow_steps") or [])[:20]
            ],
            "precision": _text(finding.get("precision"), 20),
            "problem_kind": _text(finding.get("problem_kind"), 40),
        })
    return clean


def _findings_from_sarif(data: bytes) -> List[Dict[str, Any]]:
    return _sanitise_findings(parse_codeql_sarif(json.loads(data.decode("utf-8", errors="replace"))))


# ------------------------------------------------------------------- execution

def _analyse_in_runner(runner_dir: str, upload: bytes, language: str, suite: str, threads: object,
                       timeout: float, queue_timeout: float) -> Dict[str, Any]:
    """One isolated runner job. Raises RunnerUnavailable when nothing was executed."""
    job = protocol.run_job(
        runner_dir, {"language": language, "query_suite": suite, "threads": str(threads)},
        {"source.zip": upload}, timeout=timeout, queue_timeout=queue_timeout,
        result_files={"results.sarif": _MAX_SARIF_BYTES},
    )
    meta = job.meta
    warnings = meta.get("warnings") if isinstance(meta.get("warnings"), list) else []
    if meta.get("status") != "analysed" or "results.sarif" not in job.files:
        raise protocol.RunnerError(_text(meta.get("reason") or "the runner returned no results", 2000))
    findings = _findings_from_sarif(job.files["results.sarif"])
    extracted = meta.get("files_extracted")
    return {"findings": findings, "where": "isolated-runner", "build_mode": _text(meta.get("build_mode"), 20),
            "warnings": [_text(w, 300) for w in warnings[:10]],
            "files_extracted": extracted if isinstance(extracted, int) else None}


def _analyse_locally(binary: str, scan_root: Path, work: Path, language: str, suite: str,
                     threads: object, timeout: float) -> Dict[str, Any]:
    """Build-free languages only: nothing from the project is executed."""
    assert language in _NO_BUILD_LANGUAGES
    db_dir = work / f"db-{language}"
    sarif_out = work / f"{language}.sarif"
    home = work / "home"
    home.mkdir(exist_ok=True)
    limits = [f"--threads={codeql_threads(threads)}",
              f"--ram={codeql_ram_mb(os.getenv('SIORF_SAST_CODEQL_RAM_MB'))}"]
    commands = (
        ("db create", [binary, "database", "create", str(db_dir), f"--language={language}",
                       f"--source-root={scan_root}", "--build-mode=none", "--overwrite", *limits]),
        ("analyze", [binary, "database", "analyze", str(db_dir),
                     f"codeql/{language}-queries:codeql-suites/{language}-{suite}.qls",
                     "--format=sarif-latest", f"--output={sarif_out}", *limits]),
    )
    deadline = time.monotonic() + timeout
    for stage, command in commands:
        try:
            done = subprocess.run(command, capture_output=True, text=True, check=False, env=_codeql_env(home),
                                  timeout=max(1.0, deadline - time.monotonic()), cwd=str(work))
        except subprocess.TimeoutExpired:
            raise protocol.RunnerError(f"{stage}: timed out after {int(timeout)}s") from None
        if done.returncode != 0:
            raise protocol.RunnerError(f"{stage}: {(done.stderr or '').strip()[-600:]}")
    if not sarif_out.is_file():
        raise protocol.RunnerError("analyze: no result file was written")
    findings = _findings_from_sarif(sarif_out.read_bytes())
    return {"findings": findings, "where": "api", "build_mode": "none", "warnings": [], "files_extracted": None}


def _upload_of(target: Path, work: Path) -> Path:
    """The upload as a zip file (directories are packed; links are left out)."""
    if target.is_file():
        return target
    packed = work / "upload.zip"
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in target.rglob("*"):
            if path.is_file() and not path.is_symlink():
                archive.write(path, path.relative_to(target).as_posix())
    return packed


def run_codeql_scan(
    target: Union[str, Path],
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Analyse every detected language, in the isolated runner when it is available.

    ``config``: ``query_suite``, ``timeout_seconds`` (per language), ``budget_seconds``
    (whole scan), ``threads`` (0 = automatic), ``runner_dir``.

    ``available`` is false only when no CodeQL engine could be used at all. Languages
    without results are listed in ``not_analysed`` (language -> reason), split into
    ``skipped_languages`` (not attempted) and ``failed_languages``.
    """
    config = config or {}
    probe = codeql_available()
    local_binary = probe.get("binary") if probe.get("available") else None
    runner_dir = str(config.get("runner_dir") or os.getenv(RUNNER_DIR_ENV) or "")
    suite = str(config.get("query_suite") or "security-extended")
    per_language = float(config.get("timeout_seconds", 1800.0))
    budget = float(config.get("budget_seconds") or 0) or None
    threads = config.get("threads", 0)
    started = time.monotonic()
    if not local_binary and not runner_dir:
        return {"available": False, "reason": probe.get("reason", "codeql unavailable"),
                "findings": [], "engine": "codeql"}

    work: Optional[Path] = None
    try:
        target_path = Path(target)
        work = Path(tempfile.mkdtemp(prefix="siorf-codeql-"))
        upload = _upload_of(target_path, work)
        with zipfile.ZipFile(upload) as archive:
            languages = _count_languages(
                PurePosixPath(n.replace("\\", "/")) for n in archive.namelist() if not n.endswith("/"))

        analysed: Dict[str, Any] = {}
        skipped: Dict[str, str] = {}
        failed: Dict[str, str] = {}
        findings: List[Dict[str, Any]] = []
        runner_down = "" if runner_dir else f"it is not configured ({RUNNER_DIR_ENV} is unset)"
        if runner_dir and upload.stat().st_size > _MAX_UPLOAD_BYTES:
            runner_down = "the upload is too large for the runner"
        upload_bytes = b"" if runner_down or not languages else upload.read_bytes()
        scan_root: Optional[Path] = None

        # Build-free languages last: they can still run here if the runner gives up.
        for lang in sorted(languages, key=lambda name: (name in _NO_BUILD_LANGUAGES, name)):
            if lang in _UNSUPPORTED:
                skipped[lang] = _UNSUPPORTED[lang]
                continue
            remaining = None if budget is None else budget - (time.monotonic() - started)
            if remaining is not None and remaining < _MIN_LANGUAGE_SECONDS:
                skipped[lang] = "skipped: the scan's CodeQL time budget was used up (raise SIORF_SAST_TIMEOUT)"
                continue
            timeout = per_language if remaining is None else min(per_language, remaining)
            outcome: Optional[Dict[str, Any]] = None
            try:
                if not runner_down:
                    try:
                        outcome = _analyse_in_runner(
                            runner_dir, upload_bytes, lang, suite, threads, timeout,
                            queue_timeout=timeout if remaining is None else remaining)
                    except protocol.RunnerUnavailable as exc:
                        runner_down = str(exc)
                if outcome is None:
                    if lang not in _NO_BUILD_LANGUAGES:
                        skipped[lang] = f"{_SKIP_REASON}, and the runner is unavailable: {runner_down}"
                        continue
                    if not local_binary:
                        skipped[lang] = f"skipped: {probe.get('reason')}; isolated runner unavailable: {runner_down}"
                        continue
                    if scan_root is None:
                        scan_root = work / "src"
                        safe_extract(upload, scan_root)
                    outcome = _analyse_locally(local_binary, scan_root, work, lang, suite, threads, timeout)
            except (protocol.RunnerError, OSError, ValueError, TypeError, AttributeError, KeyError,
                    RecursionError) as exc:
                failed[lang] = _text(exc, 2000) or type(exc).__name__
                continue
            for finding in outcome.pop("findings"):
                finding["language"] = lang
                findings.append(finding)
                outcome["findings_count"] = outcome.get("findings_count", 0) + 1
            outcome.setdefault("findings_count", 0)
            analysed[lang] = outcome

        not_analysed = {**skipped, **failed}
        errors = [f"{lang}: {reason}" for lang, reason in not_analysed.items()]
        usable = bool(local_binary) or bool(analysed) or bool(runner_dir and not runner_down)
        result: Dict[str, Any] = {
            "available": usable or not languages,
            "engine": "codeql",
            "version": probe.get("version"),
            "query_suite": suite,
            "languages": languages,
            "analysed": analysed,
            "skipped_languages": skipped,
            "failed_languages": failed,
            "not_analysed": not_analysed,
            "findings": findings,
            "errors": errors,
        }
        if not languages:
            result["reason"] = "no CodeQL-supported languages detected"
        elif not_analysed:
            prefix = "no CodeQL analysis ran" if not analysed else "CodeQL did not analyse every language"
            result["reason"] = f"{prefix}; " + "; ".join(errors)
        return result
    except Exception as exc:  # noqa: BLE001
        logger.warning("CodeQL pass failed: %s", exc)
        return {"available": False, "reason": str(exc), "findings": [], "engine": "codeql"}
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
