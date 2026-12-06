"""Dogfood gate: scan this repository's own tracked source with the platform's SAST engine.

Fails (exit 1) when a *confirmed* critical/high finding exists that is not listed in
.ci/self-scan-baseline.json. Pattern-only matches stay advisory (needs_review) and are
printed, never silently dropped.

    python scripts/ci_self_scan.py [--baseline .ci/self-scan-baseline.json] [--write-baseline]
"""
from __future__ import annotations

import argparse
import asyncio
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Tracked files only, minus tests/fixtures and vendored/generated trees.
_EXCLUDE_PREFIXES = ("tests/", "frontend/node_modules/", "frontend/.next/", "red_team/", "mobile/", "docs/", "alembic/versions/")


def _tracked_zip() -> bytes:
    names = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in filter(None, names):
            if name.startswith(_EXCLUDE_PREFIXES):
                continue
            path = ROOT / name
            if path.is_file() and path.stat().st_size <= 2 * 1024 * 1024:
                zf.write(path, name)
    return buf.getvalue()


def _key(f: dict) -> str:
    return f"{f['rule_id']}|{f['file']}|{(f.get('snippet') or '').strip()[:120]}"


async def _scan(enable_semgrep: bool, enable_codeql: bool) -> dict:
    from siorf.sast.engine import SASTEngine
    return await SASTEngine({"enable_semgrep": enable_semgrep, "enable_codeql": enable_codeql, "max_findings": 20000}).analyze_upload(_tracked_zip(), "self.zip")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", default=str(ROOT / ".ci" / "self-scan-baseline.json"))
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--semgrep", action="store_true")
    ap.add_argument("--codeql", action="store_true")
    args = ap.parse_args()

    result = asyncio.run(_scan(args.semgrep, args.codeql))
    shown = [f for f in result["findings"] if f.get("confidence_tier") != "suppressed"]
    blocking = [f for f in shown if f.get("confidence_tier") == "confirmed" and f["severity"] in ("critical", "high")]
    baseline_path = Path(args.baseline)

    if args.write_baseline:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps(sorted({_key(f) for f in blocking}), indent=2) + "\n", encoding="utf-8")
        print(f"baseline written: {len(blocking)} entries -> {baseline_path}")
        return 0

    accepted = set(json.loads(baseline_path.read_text(encoding="utf-8"))) if baseline_path.exists() else set()
    new = [f for f in blocking if _key(f) not in accepted]
    print(f"files={result['files_scanned']} tiers={result['tier_counts']} engines={'+'.join(['pattern'] + (['semgrep'] if args.semgrep else []) + (['codeql'] if args.codeql else []))}")
    for f in shown:
        mark = "BLOCK" if f in new else "info "
        print(f"[{mark}] {f['confidence_tier']:<12} {f['severity']:<8} {f['file']}:{f['line']} {f['rule_id']}")
    if new:
        print(f"\n{len(new)} new confirmed critical/high finding(s) - fix them or (after review) add to the baseline.")
        return 1
    print("\nself-scan gate passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
