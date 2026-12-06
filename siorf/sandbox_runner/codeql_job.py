"""Runner-side CodeQL job: build a database for one language and run its security suite.

Only ever runs inside the isolated runner: database creation may execute the uploaded
project's build (Makefile, Gradle, MSBuild, go generate ...).
"""

from __future__ import annotations

import os
import re
import shutil
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .archive import safe_extract
from .resources import codeql_ram_mb, codeql_threads

SARIF_NAME = "results.sarif"
MAX_SARIF_BYTES = 64 * 1024 * 1024
SUITE_PATTERN = re.compile(r"^[a-z0-9-]{1,64}$")

# Build modes in order of preference. "none" does not compile the project (the Java and
# C# extractors may still call build tools to look for dependencies, so it stays in the
# sandbox). C/C++ and Go are more accurate from a real build; Go has no "none" mode.
BUILD_MODES = {
    "python": ("none",),
    "javascript": ("none",),
    "ruby": ("none",),
    "java": ("none", "autobuild"),
    "csharp": ("none", "autobuild"),
    "cpp": ("autobuild", "none"),
    "go": ("autobuild",),
}
SUFFIXES = {
    "python": (".py",), "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"), "ruby": (".rb",),
    "java": (".java",), "csharp": (".cs",), "cpp": (".c", ".cc", ".cpp", ".h", ".hpp"), "go": (".go",),
}
_NETWORK_FAILURE = re.compile(
    r"could not resolve host|unknownhostexception|temporary failure in name resolution|network is unreachable|"
    r"no such host|dial tcp|GOPROXY=off|module lookup disabled|unable to load the service index|NU1301|"
    r"could not transfer artifact|could not resolve all (files|artifacts|dependencies)", re.IGNORECASE)


def build_environment() -> Dict[str, str]:
    """Environment for the extractors and project builds: tool locations only, offline settings."""
    home = os.environ.get("HOME", "/home/anaveshak")
    env = {name: os.environ[name] for name in ("PATH", "LANG", "LC_ALL", "JAVA_HOME", "DOTNET_ROOT")
           if name in os.environ}
    env.update({
        "HOME": home, "TMPDIR": "/tmp",
        "GOPATH": f"{home}/go", "GOCACHE": f"{home}/go-cache", "GOPROXY": "off", "GOSUMDB": "off",
        "GOTOOLCHAIN": "local", "GOTELEMETRY": "off",
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        "DOTNET_CLI_HOME": home, "NUGET_PACKAGES": f"{home}/nuget", "GRADLE_USER_HOME": f"{home}/gradle",
    })
    return env


def _failure_reason(stdout: str, stderr: str) -> str:
    lines = [line.strip() for line in (stdout + "\n" + stderr).splitlines() if line.strip()]
    marked = [line for line in lines if re.search(r"\b(error|fatal|failed|exception)\b", line, re.IGNORECASE)]
    return " | ".join((marked[-6:] or lines[-6:]))[:900] or "no output"


def _extracted_files(database: Path, source: Path, language: str) -> int:
    """How many of the uploaded files of this language ended up in the database."""
    try:
        prefix = str(source).strip("/") + "/"
        with zipfile.ZipFile(database / "src.zip") as archive:
            return sum(1 for name in archive.namelist()
                       if name.startswith(prefix) and name.lower().endswith(SUFFIXES[language]))
    except (OSError, zipfile.BadZipFile):
        return 0


def handle(spec: Dict[str, Any], context) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    language = str(spec.get("language"))
    suite = str(spec.get("query_suite") or "security-extended")
    if language not in BUILD_MODES or not SUITE_PATTERN.match(suite):
        return {"status": "failed", "reason": "unsupported language or query suite"}, {}
    threads = str(codeql_threads(spec.get("threads") or os.environ.get("SIORF_SAST_CODEQL_THREADS", 0)))
    ram = str(codeql_ram_mb(os.environ.get("SIORF_SAST_CODEQL_RAM_MB")))
    env = build_environment()
    attempts: List[Dict[str, Any]] = []
    modes = BUILD_MODES[language]

    for index, mode in enumerate(modes):
        if context.remaining() < 20:
            break
        # Leave a later fallback part of the budget if this attempt hangs.
        limit = context.remaining() * (0.65 if index + 1 < len(modes) else 1.0)
        started = time.monotonic()
        root = context.work / f"attempt-{index}"
        source, database, sarif = root / "src", root / "db", root / SARIF_NAME
        safe_extract(context.job_dir / "source.zip", source)
        attempt: Dict[str, Any] = {"build_mode": mode}
        attempts.append(attempt)
        code, out, err = context.run(
            ["codeql", "database", "create", str(database), f"--language={language}", f"--source-root={source}",
             f"--build-mode={mode}", f"--threads={threads}", f"--ram={ram}", "--overwrite"],
            env, root, limit=limit)
        warnings = []
        if _NETWORK_FAILURE.search(out + err):
            warnings.append("dependencies could not be downloaded (the sandbox has no network)")
        if code != 0:
            attempt.update(status="failed", stage="database create",
                           reason="timed out" if code is None else _failure_reason(out, err))
        else:
            code, out, err = context.run(
                ["codeql", "database", "analyze", str(database),
                 f"codeql/{language}-queries:codeql-suites/{language}-{suite}.qls", "--format=sarif-latest",
                 f"--output={sarif}", f"--threads={threads}", f"--ram={ram}"], env, root)
            if code != 0:
                attempt.update(status="failed", stage="analyze",
                               reason="timed out" if code is None else _failure_reason(out, err))
            elif not sarif.is_file() or sarif.is_symlink() or sarif.stat().st_size > MAX_SARIF_BYTES:
                attempt.update(status="failed", stage="analyze", reason="no usable result file (missing or too large)")
        attempt["seconds"] = round(time.monotonic() - started, 1)
        if warnings:
            attempt["warnings"] = warnings
        if "status" not in attempt:
            attempt["status"] = "analysed"
            for earlier in attempts[:-1]:
                warnings.append(f"build-mode {earlier['build_mode']} failed, fell back to {mode}: "
                                f"{earlier.get('reason', '')}"[:600])
                warnings.extend(w for w in earlier.get("warnings", []) if w not in warnings)
            if mode == "none" and language in ("java", "csharp", "cpp"):
                warnings.append("analysed without a build: flows through unavailable dependencies or generated "
                                "code may be missed")
            meta = {"status": "analysed", "language": language, "build_mode": mode, "attempts": attempts,
                    "warnings": warnings, "files_extracted": _extracted_files(database, source, language),
                    "threads": int(threads), "ram_mb": int(ram)}
            return meta, {SARIF_NAME: sarif.read_bytes()}
        shutil.rmtree(root, ignore_errors=True)

    reason = "; ".join(
        f"build-mode {a['build_mode']}: {a.get('stage', 'job')} failed: {a.get('reason', '')}"
        + (f" ({a['warnings'][0]})" if a.get("warnings") else "") for a in attempts) or "time budget exhausted"
    return {"status": "failed", "language": language, "reason": reason[:2000], "attempts": attempts}, {}
