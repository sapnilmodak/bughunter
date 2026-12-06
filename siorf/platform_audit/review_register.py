"""Manual review register: human/AI-reviewed findings and capability assessments, kept in the repo they describe.

The register is data (JSON) so that reviewed conclusions persist and are traceable. The engine never trusts it
blindly: every cited file is re-hashed on import and an item is marked STALE_REVIEW when the file no longer
matches the hash recorded when the reviewer last confirmed it (``pin``). Evidence paths are confined to the
audited repository root.

    python -m siorf.platform_audit.review_register pin [repo_root]    # record current hashes after re-reviewing
    python -m siorf.platform_audit.review_register check [repo_root]  # list stale/missing evidence
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from siorf.platform_audit.scanner import RepoBoundaryError, RepoScanner

REGISTER_REL = "siorf/platform_audit/reviews/manual_reviews.json"
SEVERITIES = {"critical", "high", "medium", "low", "info"}
IMPL_STATUSES = {"IMPLEMENTED_AND_VERIFIED", "IMPLEMENTED_UNVERIFIED", "PARTIALLY_IMPLEMENTED", "UI_ONLY",
                 "MOCK_IMPLEMENTATION", "BROKEN", "UNUSED", "MISSING"}
REL_CLASSES = {"VERIFIED_RELATIONSHIP", "INFERRED_RELATIONSHIP", "UNVERIFIED_RELATIONSHIP", "SIMULATED_RELATIONSHIP"}
MAX_REGISTER_BYTES = 1_000_000


class ReviewRegisterError(ValueError):
    """The register exists but is malformed. Surfaced as a failed stage, never ignored."""


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise ReviewRegisterError(msg)


def _validate_evidence(owner: str, evs: Any) -> None:
    _need(isinstance(evs, list), f"{owner}: evidence must be a list")
    for e in evs:
        _need(isinstance(e, dict) and isinstance(e.get("path"), str) and e["path"], f"{owner}: evidence needs a path")
        _need(not e["path"].startswith(("/", "\\")) and ".." not in Path(e["path"]).parts, f"{owner}: evidence path must be repo-relative")
        for k in ("line_start", "line_end"):
            _need(e.get(k) is None or (isinstance(e[k], int) and e[k] >= 1), f"{owner}: {k} must be a positive integer")
        if e.get("line_start") and e.get("line_end"):
            _need(e["line_end"] >= e["line_start"], f"{owner}: line_end before line_start")


def validate_register(data: Any) -> Dict[str, Any]:
    _need(isinstance(data, dict), "register must be a JSON object")
    _need(data.get("schema_version") == 1, "unsupported schema_version (expected 1)")
    _need(isinstance(data.get("findings", []), list), "findings must be a list")
    seen = set()
    for f in data.get("findings", []):
        _need(isinstance(f, dict), "finding must be an object")
        fid = f.get("id")
        _need(isinstance(fid, str) and fid and fid not in seen, f"finding id missing or duplicated: {fid!r}")
        seen.add(fid)
        _need(f.get("severity") in SEVERITIES, f"{fid}: severity must be one of {sorted(SEVERITIES)}")
        for k in ("title", "description", "remediation"):
            _need(isinstance(f.get(k), str) and f[k].strip(), f"{fid}: {k} is required")
        _need(f.get("evidence"), f"{fid}: at least one evidence item is required (no unsupported conclusions)")
        _validate_evidence(fid, f["evidence"])
    for key, a in (data.get("assessments") or {}).items():
        _need(isinstance(a, dict) and isinstance(a.get("features"), list), f"assessment {key}: features list required")
        for ft in a["features"]:
            _need(ft.get("status") in IMPL_STATUSES, f"assessment {key}/{ft.get('name')}: invalid status {ft.get('status')!r}")
            _need(ft.get("relationship_class") in (None, *REL_CLASSES), f"assessment {key}/{ft.get('name')}: invalid relationship_class")
            _validate_evidence(f"{key}/{ft.get('name')}", ft.get("evidence", []))
    return data


def load_register(scanner: RepoScanner) -> Optional[Dict[str, Any]]:
    """Return the validated register of the audited repo, or None when it has none (e.g. a foreign repo)."""
    path = scanner.safe(REGISTER_REL)
    if not path.is_file():
        return None
    _need(path.stat().st_size <= MAX_REGISTER_BYTES, "register is unreasonably large")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReviewRegisterError(f"register is not valid JSON: {exc.msg} (line {exc.lineno})") from exc
    return validate_register(data)


def _check_evidence(scanner: RepoScanner, e: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve one evidence item against the working tree. state: current | stale | missing."""
    try:
        p = scanner.safe(e["path"])
    except RepoBoundaryError:
        return {**e, "state": "missing", "sha256": None}
    if not p.is_file():
        return {**e, "state": "missing", "sha256": None}
    cur = scanner.sha(p)
    pinned = e.get("reviewed_sha256")
    if not pinned:
        return {**e, "state": "stale", "sha256": cur, "reason": "never pinned: reviewer has not confirmed this file's hash"}
    return {**e, "state": "current" if pinned == cur else "stale", "sha256": cur,
            **({} if pinned == cur else {"reason": "file changed since it was reviewed"})}


def evaluate(scanner: RepoScanner, register: Dict[str, Any]) -> Dict[str, Any]:
    """Annotate every evidence item with current/stale/missing; roll the state up to its finding/feature."""
    findings: List[Dict[str, Any]] = []
    for f in register.get("findings", []):
        evs = [_check_evidence(scanner, e) for e in f["evidence"]]
        findings.append({**f, "evidence": evs, "stale": any(e["state"] != "current" for e in evs)})
    assessments: Dict[str, Any] = {}
    for key, a in (register.get("assessments") or {}).items():
        feats = []
        for ft in a["features"]:
            evs = [_check_evidence(scanner, e) for e in ft.get("evidence", [])]
            feats.append({**ft, "evidence": evs, "stale": any(e["state"] != "current" for e in evs)})
        assessments[key] = {**a, "features": feats, "stale": any(x["stale"] for x in feats)}
    return {"findings": findings, "assessments": assessments, "reviewed_at": register.get("reviewed_at"),
            "reviewer": register.get("reviewer"), "verification_method": register.get("verification_method")}


def pin(root: Path) -> int:
    """Record the current sha256 of every cited file. A maintainer runs this ONLY after re-reviewing the code."""
    sc = RepoScanner(root)
    reg_path = sc.safe(REGISTER_REL)
    data = validate_register(json.loads(reg_path.read_text(encoding="utf-8")))
    n = 0

    def pin_list(evs: List[Dict[str, Any]]) -> None:
        nonlocal n
        for e in evs:
            p = sc.safe(e["path"])
            if not p.is_file():
                raise ReviewRegisterError(f"cannot pin: {e['path']} does not exist")
            e["reviewed_sha256"] = sc.sha(p)      # same normalised hash the importer compares against
            n += 1
    for f in data.get("findings", []):
        pin_list(f["evidence"])
    for a in (data.get("assessments") or {}).values():
        for ft in a["features"]:
            pin_list(ft.get("evidence", []))
    reg_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return n


def main(argv: List[str]) -> int:
    cmd = argv[0] if argv else "check"
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parents[2]
    if cmd == "pin":
        print(f"pinned {pin(root)} evidence hashes")
        return 0
    sc = RepoScanner(root)
    reg = load_register(sc)
    if reg is None:
        print("no review register in this repository")
        return 0
    ev = evaluate(sc, reg)
    bad = [(f["id"], e["path"], e["state"]) for f in ev["findings"] for e in f["evidence"] if e["state"] != "current"]
    bad += [(f"{k}/{ft['name']}", e["path"], e["state"]) for k, a in ev["assessments"].items() for ft in a["features"] for e in ft["evidence"] if e["state"] != "current"]
    for b in bad:
        print("STALE/MISSING:", *b)
    print(f"{len(bad)} evidence item(s) need re-review")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
