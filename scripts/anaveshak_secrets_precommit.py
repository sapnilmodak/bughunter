#!/usr/bin/env python3
"""Pre-commit / CI hook: scan files for secrets using offline rules.

Usage (from repo root)::

    python scripts/anaveshak_secrets_precommit.py              # staged files
    python scripts/anaveshak_secrets_precommit.py --tracked    # all git-tracked files (CI)

Exit codes:
    0  no secret findings
    1  one or more offline secret rule hits
    2  usage / git / unexpected error
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

# Allow running from repo root without installing the package.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from siorf.secrets_scan.rules import scan_content, scan_filename  # noqa: E402


_SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
    ".gz", ".bz2", ".xz", ".7z", ".exe", ".dll", ".so", ".dylib",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".wasm",
}
_MAX_FILE_BYTES = 1024 * 1024

# Path prefixes that are allowed to contain secret-shaped strings.
# The secrets-scanner's own test corpora intentionally embed fake AWS keys,
# PEM blocks, connection URIs, etc. to exercise the detection rules. Real
# secrets in this repo always live in .env (git-ignored) and never in tests,
# so a hit under tests/ is a fixture, not a leak.
_ALLOWLIST_PREFIXES = (
    "tests/",
    "siorf/tests_yaml/",
    # The detection engine's own rule/pattern source: it defines the secret
    # regexes and literal signatures (e.g. the PGP header) it looks for, so it
    # necessarily "contains" every pattern. Scanning it reports the engine, not
    # a leak.
    "siorf/secrets_scan/rules.py",
)

# Substrings that mark an obvious, intentional placeholder credential rather
# than a real one (used in .env.example and client-demo install scripts).
_PLACEHOLDER_MARKERS = (
    "your-secure", "your_secure", "your-password", "change-this", "changeme",
    "change-me", "replace-me", "replace_me", "placeholder", "example",
    "redacted", "xxxx", "<", "secret-here", "secret_here",
)


def _is_placeholder_credential(line: str) -> bool:
    """True when a flagged connection-URI line carries no real secret, only a
    substituted placeholder: a shell/env interpolation (``${VAR}``), an
    f-string/format field (``{var}``), or the literal word ``password`` used in
    a docstring example (``postgresql://user:password@host``)."""
    if "${" in line:
        return True
    # f-string / str.format field such as redis://default:{redis_password}@...
    if re.search(r"://[^\s/@]*:\{[^{}\s]+\}@", line):
        return True
    # bare shell / PowerShell variable in the credential position, e.g.
    # redis://default:$redisPassword@redis or postgresql://siorf:$pw@host
    if re.search(r"://[^\s/@]*:\$[A-Za-z_{]", line):
        return True
    # literal example words rather than an actual credential value
    if re.search(r"://(?:user|username):(?:password|pass|secret)@", line, re.IGNORECASE):
        return True
    # obvious placeholder markers anywhere on the line (.env.example etc.)
    lowered = line.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    return False


def _staged_files() -> List[str]:
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(_REPO_ROOT),
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "git diff --cached failed")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _tracked_files() -> List[str]:
    result = subprocess.run(
        ["git", "ls-files"],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(_REPO_ROOT),
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "git ls-files failed")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _read_blob(path: str, *, from_index: bool) -> Optional[bytes]:
    if from_index:
        result = subprocess.run(
            ["git", "show", f":{path}"],
            capture_output=True,
            check=False,
            cwd=str(_REPO_ROOT),
        )
        if result.returncode != 0:
            return None
        return result.stdout
    try:
        return (_REPO_ROOT / path).read_bytes()
    except OSError:
        return None


def scan_paths(
    paths: Sequence[str],
    *,
    from_index: bool = True,
) -> List[Tuple[str, str, int, str]]:
    """Return list of (file, rule_id, line, description) for offline hits."""
    hits: List[Tuple[str, str, int, str]] = []
    for path in paths:
        norm = path.replace("\\", "/")
        if norm.startswith(_ALLOWLIST_PREFIXES):
            continue
        suffix = Path(path).suffix.lower()
        if suffix in _SKIP_SUFFIXES:
            continue

        filename_hit = scan_filename(path)
        if filename_hit is not None:
            hits.append((path, filename_hit.rule_id, filename_hit.line, filename_hit.description))

        raw = _read_blob(path, from_index=from_index)
        if raw is None:
            continue
        if len(raw) > _MAX_FILE_BYTES or b"\x00" in raw[:1024]:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue

        content_lines = text.splitlines()
        for finding in scan_content(path, text):
            line_text = (
                content_lines[finding.line - 1]
                if 0 < finding.line <= len(content_lines)
                else ""
            )
            if _is_placeholder_credential(line_text):
                continue
            hits.append((path, finding.rule_id, finding.line, finding.description))
    return hits


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline secrets scan for pre-commit / CI")
    parser.add_argument(
        "--tracked",
        action="store_true",
        help="Scan all git-tracked files (CI / push-protection style) instead of the index",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        paths = _tracked_files() if args.tracked else _staged_files()
    except Exception as exc:  # noqa: BLE001
        print(f"anaveshak_secrets_precommit: {exc}", file=sys.stderr)
        return 2

    if not paths:
        return 0

    hits = scan_paths(paths, from_index=not args.tracked)
    if not hits:
        return 0

    scope = "tracked" if args.tracked else "staged"
    print(f"anaveshak_secrets_precommit: secret findings in {scope} files:", file=sys.stderr)
    for path, rule_id, line, description in hits:
        loc = f"{path}:{line}" if line else path
        print(f"  [{rule_id}] {loc} — {description}", file=sys.stderr)
    print(
        f"\n{len(hits)} finding(s). Remove or revoke secrets before committing.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
