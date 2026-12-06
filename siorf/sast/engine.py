"""
SAST Engine - Orchestrates a static-analysis vulnerability scan over an
uploaded source-code zip.

Stages (reported via progress_callback): validating -> extracting ->
scanning -> aggregating -> complete. Mirrors siorf/code_audit/engine.py's
staged progress-callback pattern, and reuses its tree_walker for safe
zip extraction (zip-slip proof, pre-decompression size/count/depth caps)
rather than reimplementing that logic.
"""

import asyncio
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, List, Optional

from siorf.code_audit.tree_walker import ExtractedFile, extract_source_files
from siorf.sast.models import FileStat, SASTFinding, SASTResult
from siorf.sast.rules import ALL_RULES, ALL_WINDOW_RULES, scan_lines
from siorf.sast.triage import apply_sast_tiers, is_counted_audit_rule, normalize_cwe, vuln_class
from siorf.finding_validation.proof import build_proof
from siorf.utils.logger import Logger
from siorf.utils.scoring import score_to_band

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]

# Engine proof fields preserved from adapter output for triage.
_PROOF_KEYS = ("has_dataflow_path", "has_dataflow_trace", "dataflow_steps", "precision", "problem_kind",
               "unresolved_hop")

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.1}

# Only languages with at least one rule in siorf/sast/rules.py are worth
# scanning; extensions outside this set are still extracted (for language
# breakdown reporting) but produce no findings since no rule applies.
_LANGUAGE_BY_SUFFIX = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript",
    ".tsx": "TypeScript", ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".rs": "Rust",
    ".cs": "C#", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".hpp": "C++",
    ".rb": "Ruby", ".php": "PHP", ".swift": "Swift", ".scala": "Scala", ".dart": "Dart",
    ".vue": "Vue", ".svelte": "Svelte",
}


class SASTEngine:
    """
    Runs static vulnerability-pattern rules over every source file in an
    uploaded codebase zip. Pure text/regex analysis - never executes,
    imports, or subprocesses any uploaded content.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.max_total_uncompressed_bytes = int(
            self.config.get("max_total_uncompressed_bytes", 200 * 1024 * 1024)
        )
        self.max_file_count = int(self.config.get("max_file_count", 5000))
        self.max_file_size_bytes = int(self.config.get("max_file_size_bytes", 2 * 1024 * 1024))
        self.max_depth = int(self.config.get("max_depth", 20))
        self.max_findings = int(self.config.get("max_findings", 5000))
        # Optional Semgrep pass (AST/dataflow). Off by default so environments
        # without the binary keep the existing pattern-only path unchanged.
        self.enable_semgrep = bool(self.config.get("enable_semgrep", False))
        self.semgrep_config = dict(self.config.get("semgrep") or {})
        # Optional CodeQL pass (deepest tier: full interprocedural dataflow).
        # Heavy (per-language DB build) so off by default; degrades gracefully
        # when the `codeql` CLI is absent.
        self.enable_codeql = bool(self.config.get("enable_codeql", False))
        self.codeql_config = dict(self.config.get("codeql") or {})
        # Anaveshak's own Python data-flow analysis (siorf/sast/pytaint).
        # Pure `ast` interpretation, no external tool; on by default.
        self.enable_taint = bool(self.config.get("enable_taint", True))
        # The same for Java, JavaScript/TypeScript and Go (siorf/sast/flow), on tree-sitter.
        self.enable_flow = bool(self.config.get("enable_flow", self.enable_taint))
        self.taint_budget_seconds = float(self.config.get("taint_budget_seconds", 120))
        # Reachability gating annotates each finding with whether its file is
        # reached from an application entrypoint (pure-Python, no external
        # tooling). On by default; set enable_reachability=False to skip.
        self.enable_reachability = bool(self.config.get("enable_reachability", True))

    async def analyze_upload(
        self,
        zip_bytes: bytes,
        filename: str,
        progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    progress_callback(stage, pct)
                except Exception:  # noqa: BLE001
                    pass

        report("validating", 0.05)
        if not zip_bytes:
            raise ValueError("Empty upload")

        report("extracting", 0.15)
        files, files_skipped = extract_source_files(
            zip_bytes,
            max_total_uncompressed_bytes=self.max_total_uncompressed_bytes,
            max_file_count=self.max_file_count,
            max_file_size_bytes=self.max_file_size_bytes,
            max_depth=self.max_depth,
        )

        report("scanning", 0.35)
        result = SASTResult()
        all_findings: List[SASTFinding] = []
        language_counts: Counter = Counter()
        semgrep_meta: Optional[Dict[str, Any]] = None

        total = max(1, len(files))
        for idx, f in enumerate(files):
            language = self._language_of(f)
            file_findings = scan_lines(f.path, language, f.content.splitlines())
            all_findings.extend(file_findings)
            language_counts[language] += 1
            result.file_stats.append(FileStat(
                path=f.path, language=language, size_bytes=f.size_bytes,
                finding_count=len(file_findings),
            ))
            if idx % 25 == 0:
                report("scanning", 0.35 + 0.55 * (idx / total))

        taint_meta: Optional[Dict[str, Any]] = None
        if self.enable_taint and any(f.path.lower().endswith(".py") for f in files):
            report("dataflow", 0.83)
            taint_meta = await asyncio.to_thread(self._run_taint, files)
            all_findings.extend(self._traced_findings(taint_meta.pop("findings", [])))

        flow_meta: Optional[Dict[str, Any]] = None
        if self.enable_flow and any(f.path.lower().endswith(self._flow_suffixes()) for f in files):
            report("dataflow", 0.84)
            flow_meta = await asyncio.to_thread(self._run_flow, files)
            all_findings.extend(self._traced_findings(flow_meta.pop("findings", [])))

        audit_raw: List[Dict[str, Any]] = []
        if self.enable_semgrep:
            report("semgrep", 0.85)
            # The adapters run their CLIs with blocking subprocess calls: keep them off the event loop.
            semgrep_meta = await asyncio.to_thread(self._run_optional_semgrep, zip_bytes)
            # Review-prompt rules never join the findings list, so nothing that counts,
            # scores or gates on findings sees them - except the few counted ones.
            audit = (semgrep_meta or {}).pop("audit_findings", None) or []
            counted = [raw for raw in audit if is_counted_audit_rule(raw.get("rule_id"))]
            audit_raw = [raw for raw in audit if not is_counted_audit_rule(raw.get("rule_id"))]
            for raw in [*((semgrep_meta or {}).get("findings") or []), *counted]:
                all_findings.append(SASTFinding(
                    rule_id=str(raw.get("rule_id") or "semgrep"),
                    cwe=str(raw.get("cwe") or ""),
                    category=str(raw.get("category") or "sast"),
                    file=str(raw.get("file") or ""),
                    line=int(raw.get("line") or 0),
                    language=str(raw.get("language") or ""),
                    severity=str(raw.get("severity") or "medium"),
                    description=str(raw.get("description") or ""),
                    snippet=str(raw.get("snippet") or ""),
                    confidence=str(raw.get("confidence") or "high"),
                    engine="semgrep",
                    extra={k: raw.get(k) for k in _PROOF_KEYS if k in raw},
                ))

        codeql_meta: Optional[Dict[str, Any]] = None
        if self.enable_codeql:
            report("codeql", 0.88)
            codeql_meta = await asyncio.to_thread(self._run_optional_codeql, zip_bytes)
            for raw in (codeql_meta or {}).get("findings") or []:
                all_findings.append(SASTFinding(
                    rule_id=str(raw.get("rule_id") or "codeql"),
                    cwe=str(raw.get("cwe") or ""),
                    category=str(raw.get("category") or "codeql"),
                    file=str(raw.get("file") or ""),
                    line=int(raw.get("line") or 0),
                    language=str(raw.get("language") or ""),
                    severity=str(raw.get("severity") or "medium"),
                    description=str(raw.get("description") or ""),
                    snippet=str(raw.get("snippet") or ""),
                    confidence=str(raw.get("confidence") or "high"),
                    engine="codeql",
                    extra={k: raw.get(k) for k in _PROOF_KEYS if k in raw},
                ))

        report("aggregating", 0.92)

        reachability_summary: Optional[Dict[str, int]] = None
        reach_map: Dict[str, Any] = {}
        if self.enable_reachability:
            try:
                from siorf.sast.reachability import build_reachability
                reach_map = build_reachability(
                    [(f.path, f.content) for f in files]
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Reachability pass failed: %s", exc)
                reach_map = {}

        truncated = len(all_findings) > self.max_findings
        if truncated:
            all_findings = all_findings[: self.max_findings]

        result.findings = all_findings
        result.files_scanned = len(files)
        result.files_skipped = files_skipped
        result.truncated = truncated
        result.language_breakdown = dict(language_counts)

        # Build the ordered finding dicts, then annotate each with the
        # reachability block that tiering takes into account.
        findings_out = [
            {
                "rule_id": f.rule_id, "cwe": f.cwe, "category": f.category, "file": f.file,
                "line": f.line, "language": f.language, "severity": f.severity,
                "description": f.description, "snippet": f.snippet, "confidence": f.confidence,
                "engine": f.engine,
                "llm_available": f.llm_available, "llm_explanation": f.llm_explanation,
                "llm_exploitability": f.llm_exploitability,
                **f.extra,
            }
            for f in sorted(
                result.findings, key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True
            )
        ]
        if self.enable_reachability and reach_map:
            try:
                from siorf.sast.reachability import gate_findings
                reachability_summary = gate_findings(findings_out, reach_map)
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Reachability gating failed: %s", exc)
        # Assign confidence tiers and merge duplicates BEFORE counting, so the
        # severity/category counts and the risk score describe only what a
        # reviewer is shown - keyword-only (suppressed) matches never inflate
        # them. Ordering: confirmed first, then needs_review, then suppressed.
        tier_counts = apply_sast_tiers(findings_out)
        _tier_rank = {"confirmed": 0, "needs_review": 1, "suppressed": 2}
        findings_out.sort(key=lambda x: (
            _tier_rank.get(x.get("confidence_tier"), 3),
            -_SEVERITY_ORDER.get(x.get("severity"), 0),
        ))
        shown = [f for f in findings_out if f.get("confidence_tier") != "suppressed"]
        confirmed = [f for f in findings_out if f.get("confidence_tier") == "confirmed"]
        # Per-file counts reflect shown findings too (not raw keyword hits).
        shown_per_file = Counter(f["file"] for f in shown)
        for stat in result.file_stats:
            stat.finding_count = shown_per_file.get(stat.path, 0)
        result.counts_by_category = dict(Counter(f["category"] for f in shown))
        result.counts_by_severity = dict(Counter(f["severity"] for f in shown))
        advisory = self._advisory_findings(audit_raw, shown)
        if advisory and reach_map:
            try:
                from siorf.sast.reachability import gate_findings
                gate_findings(advisory, reach_map)
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("Reachability annotation failed: %s", exc)
        advisory_truncated = len(advisory) > self.max_findings
        advisory = advisory[: self.max_findings]
        tier_counts["advisory"] = len(advisory)
        result.summary = (self._build_summary(result) + self._codeql_coverage_note(codeql_meta)
                          + self._taint_coverage_note(taint_meta) + self._flow_coverage_note(flow_meta))
        if advisory:
            result.summary += (f" {len(advisory)} advisory audit-rule match(es) are listed separately"
                               " and not counted.")
        # Only confirmed (dataflow-proven, or very-high-precision) findings move
        # the risk score; unverified signals are shown but do not tank it.
        result.risk_score = self._calculate_risk_score_from(confirmed, result.files_scanned)
        result.risk_band = score_to_band(result.risk_score)

        for fo in findings_out + advisory:
            fo["proof"] = build_proof({
                "rule_id": fo["rule_id"],
                "file": fo["file"],
                "line": fo["line"],
                "language": fo["language"],
                "severity": fo["severity"],
                "description": fo["description"],
                "snippet": fo["snippet"],
                "confidence": fo["confidence"],
                "evidence": {
                    "rule_id": fo["rule_id"],
                    "cwe": fo["cwe"],
                    "file": fo["file"],
                    "line": fo["line"],
                    "language": fo["language"],
                    "snippet": fo["snippet"],
                },
            })

        report("complete", 1.0)

        return {
            "filename": filename,
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "truncated": result.truncated,
            "language_breakdown": result.language_breakdown,
            "language_coverage": [
                {
                    "language": language,
                    "files_scanned": count,
                    # Language-specific pattern rules only; generic secret/crypto
                    # rules run on every file but are not coverage of a language.
                    "rules_available": any(
                        language in rule.languages for rule in (*ALL_RULES, *ALL_WINDOW_RULES)
                    ),
                }
                for language, count in sorted(result.language_breakdown.items())
            ],
            "counts_by_category": result.counts_by_category,
            "counts_by_severity": result.counts_by_severity,
            "summary": result.summary,
            "risk_score": result.risk_score,
            "risk_band": result.risk_band,
            "reachability_summary": reachability_summary,
            "tier_counts": tier_counts,
            "findings": findings_out,
            "advisory_findings": advisory,
            "advisory_truncated": advisory_truncated,
            "file_stats": [
                {"path": s.path, "language": s.language, "size_bytes": s.size_bytes,
                 "finding_count": s.finding_count}
                for s in result.file_stats
            ],
            "semgrep": semgrep_meta,
            "codeql": codeql_meta,
            "dataflow": taint_meta,
            "flow": flow_meta,
        }

    @staticmethod
    def _traced_findings(raw_findings: List[Dict[str, Any]]) -> List[SASTFinding]:
        """Findings of Anaveshak's own data-flow engines."""
        return [SASTFinding(
            rule_id=raw["rule_id"], cwe=raw["cwe"], category=raw["category"], file=raw["file"],
            line=raw["line"], language=raw["language"], severity=raw["severity"],
            description=raw["description"], snippet=raw["snippet"], confidence=raw["confidence"],
            engine="taint", extra={k: raw.get(k) for k in _PROOF_KEYS if k in raw},
        ) for raw in raw_findings]

    @staticmethod
    def _flow_suffixes() -> tuple:
        from siorf.sast.flow import SUFFIXES

        return SUFFIXES

    def _run_flow(self, files: List[ExtractedFile]) -> Dict[str, Any]:
        """Run the Java/JavaScript/Go data-flow analysis; a failure never fails the scan."""
        try:
            from siorf.sast.flow import analyze_flow

            outcome = analyze_flow([(f.path, f.content) for f in files], time_budget=self.taint_budget_seconds)
            return {"available": True, **outcome}
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("Data-flow pass failed: %s", exc)
            return {"available": False, "reason": str(exc), "findings": []}

    @staticmethod
    def _flow_coverage_note(meta: Optional[Dict[str, Any]]) -> str:
        if meta is None:
            return ""
        if not meta.get("available"):
            return f" Java/JavaScript/Go data-flow analysis did not run: {str(meta.get('reason'))[:300]}."
        note = "".join(f" {language} data-flow analysis did not run: {str(reason)[:200]}."
                       for language, reason in sorted((meta.get("unavailable") or {}).items()))
        missed = len(set(meta.get("incomplete") or []) | set(meta.get("parse_errors") or []))
        if missed:
            note += f" Java/JavaScript/Go data-flow analysis was incomplete for {missed} file(s)."
        return note

    def _run_taint(self, files: List[ExtractedFile]) -> Dict[str, Any]:
        """Run the built-in Python data-flow analysis; a failure never fails the scan."""
        try:
            from siorf.sast.pytaint import analyze_python

            outcome = analyze_python([(f.path, f.content) for f in files],
                                     time_budget=self.taint_budget_seconds)
            return {"available": True, **outcome}
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("Python data-flow pass failed: %s", exc)
            return {"available": False, "reason": str(exc), "findings": []}

    @staticmethod
    def _taint_coverage_note(meta: Optional[Dict[str, Any]]) -> str:
        """Say what the data-flow pass did not cover; empty when it was off or covered everything."""
        if meta is None:
            return ""
        if not meta.get("available"):
            return f" Python data-flow analysis did not run: {str(meta.get('reason'))[:300]}."
        missed = len(meta.get("incomplete") or []) + len(meta.get("parse_errors") or [])
        return f" Python data-flow analysis was incomplete for {missed} file(s)." if missed else ""

    @staticmethod
    def _advisory_findings(raw_findings: List[Dict[str, Any]], shown: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Audit-rule matches in the finding shape, tier "advisory", worst severity
        first. One per (file, line, class); those already shown are left out."""
        reported = {(f["file"], f["line"], vuln_class(f)) for f in shown}
        out: Dict[tuple, Dict[str, Any]] = {}
        for raw in sorted(raw_findings, key=lambda r: -_SEVERITY_ORDER.get(str(r.get("severity")), 0)):
            item = {
                "rule_id": str(raw.get("rule_id") or "semgrep"),
                "cwe": normalize_cwe(raw.get("cwe")) or str(raw.get("cwe") or ""),
                "category": str(raw.get("category") or "sast"), "file": str(raw.get("file") or ""),
                "line": int(raw.get("line") or 0), "language": str(raw.get("language") or ""),
                "severity": str(raw.get("severity") or "medium"),
                "description": str(raw.get("description") or ""), "snippet": str(raw.get("snippet") or ""),
                "confidence": "low", "engine": "semgrep", "audit_rule": True,
                "llm_available": None, "llm_explanation": None, "llm_exploitability": None,
                "confidence_tier": "advisory", "evidence_strength": "weak", "confidence_score": 30,
                "confidence_reason": "Semgrep audit rule: a place worth reviewing, with no evidence that"
                                     " attacker data reaches it. Not counted in the risk score or gates.",
            }
            key = (item["file"], item["line"], vuln_class(item))
            if key in reported:
                continue
            if key in out:
                out[key].setdefault("corroborated_by", []).append(f"semgrep:{item['rule_id']}")
            else:
                out[key] = item
        return list(out.values())

    def _run_optional_semgrep(self, zip_bytes: bytes) -> Dict[str, Any]:
        """Invoke ``run_semgrep_scan`` on a temp zip when Semgrep is enabled."""
        import os
        import tempfile

        from siorf.sast.semgrep_adapter import run_semgrep_scan

        tmp: Optional[Path] = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix="siorf-sast-semgrep-", suffix=".zip")
            tmp = Path(tmp_name)
            try:
                os.write(fd, zip_bytes)
            finally:
                os.close(fd)
            return run_semgrep_scan(tmp, config=self.semgrep_config)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("Optional Semgrep pass failed: %s", exc)
            return {"available": False, "reason": str(exc), "findings": []}
        finally:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass

    def _run_optional_codeql(self, zip_bytes: bytes) -> Dict[str, Any]:
        """Invoke ``run_codeql_scan`` on a temp zip when CodeQL is enabled."""
        import os
        import tempfile

        from siorf.sast.codeql_adapter import run_codeql_scan

        tmp: Optional[Path] = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix="siorf-sast-codeql-", suffix=".zip")
            tmp = Path(tmp_name)
            try:
                os.write(fd, zip_bytes)
            finally:
                os.close(fd)
            config = dict(self.codeql_config)
            # CodeQL must end before the caller's scan timeout does, so unfinished
            # languages are reported instead of the whole scan being lost.
            scan_timeout = float(self.config.get("timeout_seconds") or 0)
            if scan_timeout and not config.get("budget_seconds"):
                config["budget_seconds"] = max(1.0, scan_timeout * 0.8)
            return run_codeql_scan(tmp, config=config)
        except Exception as exc:  # noqa: BLE001
            self.logger.warning("Optional CodeQL pass failed: %s", exc)
            return {"available": False, "reason": str(exc), "findings": []}
        finally:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass

    def _language_of(self, f: ExtractedFile) -> str:
        suffix = PurePosixPath(f.path).suffix.lower()
        return _LANGUAGE_BY_SUFFIX.get(suffix, suffix or "other")

    def _build_summary(self, result: SASTResult) -> str:
        cat = result.counts_by_category
        if not cat:
            return f"Scanned {result.files_scanned} files, no confirmed or review-level vulnerability findings."
        parts = [f"{count} {category.replace('_', ' ')}" for category, count in cat.items()]
        return f"Scanned {result.files_scanned} files: " + "; ".join(parts) + "."

    @staticmethod
    def _codeql_coverage_note(meta: Optional[Dict[str, Any]]) -> str:
        """Say in the summary what CodeQL did not cover; empty when it was off or covered everything."""
        if meta is None:
            return ""
        if not meta.get("available") and not meta.get("not_analysed"):
            return f" CodeQL did not run: {str(meta.get('reason') or 'unavailable')[:300]}."
        missed = meta.get("not_analysed") or {}
        if not missed:
            return ""
        details = "; ".join(f"{language} ({str(reason)[:300]})" for language, reason in sorted(missed.items()))
        return f" CodeQL did NOT analyse: {details}."

    def _calculate_risk_score_from(self, findings: List[Dict[str, Any]], files_scanned: int) -> int:
        """
        0-100, higher = safer. Deterministic weighted-penalty formula,
        mirroring CodeAuditEngine._calculate_honesty_score's normalization
        approach so risk scores stay comparable in scale across scan types.
        Only the findings passed in (confirmed ones) move the score.
        """
        raw_penalty = sum(_SEVERITY_WEIGHTS.get(str(f.get("severity")), 1.0) for f in findings)
        scale = max(1.0, files_scanned / 20)
        penalty = raw_penalty / scale
        score = 100.0 - penalty
        return max(0, min(100, round(score)))
