"""
Code Audit Engine - Orchestrates the code-honesty audit over an uploaded zip.

Stages (reported via progress_callback): validating -> extracting -> scanning
-> aggregating -> complete. Mirrors siorf/binary_analysis/engine.py's staged
progress-callback pattern.
"""

import asyncio
import inspect
import re
from collections import Counter
from pathlib import PurePosixPath
from typing import Any, Callable, Dict, List, Optional

from siorf.code_audit.ast_detectors import ASTHonestyScanner
from siorf.code_audit.dead_code import find_dead_code
from siorf.code_audit.deep_review import enrich_code_audit_results
from siorf.code_audit.detectors import CodeAuditScanner
from siorf.code_audit.git_blame import build_blame_index
from siorf.code_audit.mock_detectors import find_mock_and_dummy
from siorf.code_audit.models import CodeAuditFinding, CodeAuditResult, FileStat
from siorf.code_audit.paths import PRODUCTION, path_kind
from siorf.code_audit.project_index import ProjectIndex
from siorf.code_audit.tree_walker import ExtractedFile, extract_source_files
from siorf.code_audit.verifier import set_tier, verify_findings
from siorf.secrets_scan.tree_walker import extract_repo
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]

_INMEMORY_USE_RE = re.compile(
    r"\bclass\s+\w*InMemoryRepository|\bnew\s+InMemoryRepository|\bimport\s+[\w.]*InMemoryRepository|\bInMemoryRepository\s*\("
)
_DEMO_BACKEND_RE = re.compile(r"VITE_DEMO_MODE|\bnew\s+MockAdapter\s*\(")
_CONFIG_KEY_LINE_RE =re.compile(r"^\s*[\w.\-\[\]]+\s*[=:]\s*\S")

_LANGUAGE_BY_SUFFIX = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript",
    ".tsx": "TypeScript", ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".rs": "Rust",
    ".cs": "C#", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".hpp": "C++",
    ".rb": "Ruby", ".php": "PHP", ".swift": "Swift", ".scala": "Scala", ".dart": "Dart",
    ".vue": "Vue", ".svelte": "Svelte",
}

# Shared by both _calculate_honesty_score() (tree-wide) and
# _calculate_file_trust_scores() (per-file) so the two scores stay
# directly comparable - the same weighted-penalty formula at two
# granularities, not two different scoring models.
_SEVERITY_WEIGHTS = {"high": 3.0, "medium": 1.5, "low": 0.5, "info": 0.1}


class CodeAuditEngine:
    """
    Runs a static "honesty" audit over an uploaded codebase zip.

    Never executes, imports, or subprocesses any uploaded content - pure
    text/regex analysis of file contents.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.scanner = CodeAuditScanner()
        self.ast_scanner = ASTHonestyScanner()

        self.max_total_uncompressed_bytes = int(
            self.config.get("max_total_uncompressed_bytes", 200 * 1024 * 1024)
        )
        self.max_file_count = int(self.config.get("max_file_count", 5000))
        self.max_file_size_bytes = int(self.config.get("max_file_size_bytes", 2 * 1024 * 1024))
        self.max_depth = int(self.config.get("max_depth", 20))
        self.max_findings = int(self.config.get("max_findings", 5000))
        self.orphan_detection_enabled = bool(self.config.get("orphan_detection_enabled", True))
        self.git_blame_enabled = bool(self.config.get("git_blame_enabled", True))
        self.max_blame_commits = int(self.config.get("max_blame_commits", 500))

    async def analyze_upload(
        self,
        zip_bytes: bytes,
        filename: str,
        progress_callback: ProgressCallback = None,
    ) -> Dict[str, Any]:
        # progress_callback (siorf/api/routers/code_audit.py's
        # _run_audit_background) is itself `async def` since it awaits a DB
        # write - calling it without awaiting just creates an un-awaited
        # coroutine object that's silently discarded (a RuntimeWarning at
        # GC time, not an error), so progress never actually reaches the
        # DB. report() must be async and every call site must await it.
        async def report(stage: str, pct: float) -> None:
            if progress_callback:
                try:
                    result = progress_callback(stage, pct)
                    if inspect.isawaitable(result):
                        await result
                except Exception:  # noqa: BLE001
                    pass

        await report("validating", 0.05)
        if not zip_bytes:
            raise ValueError("Empty upload")

        await report("extracting", 0.15)
        # extract_source_files() is pure in-memory zip parsing over a single
        # bounded archive - fast even for large uploads, so it's left on the
        # event loop directly.
        files, files_skipped = extract_source_files(
            zip_bytes,
            max_total_uncompressed_bytes=self.max_total_uncompressed_bytes,
            max_file_count=self.max_file_count,
            max_file_size_bytes=self.max_file_size_bytes,
            max_depth=self.max_depth,
        )

        # extract_source_files() explicitly skips .git (see tree_walker.py's
        # SKIP_DIR_SEGMENTS) since it's built for scanning source content -
        # git-blame attribution needs a separate extraction pass over the
        # same zip that specifically pulls .git internals. Reuses
        # secrets_scan's extract_repo() rather than a second bespoke
        # zip-parsing implementation.
        #
        # Both extract_repo() and build_blame_index() are pure-stdlib,
        # synchronous, CPU-bound work (packfile decompression + delta
        # resolution, then an O(commits x tree size) walk over up to
        # max_blame_commits=500 commits). On a real repo's full history this
        # can run for tens of seconds to minutes with zero await points in
        # between, which freezes the entire process's event loop for that
        # whole span - not just this one request, but every other request
        # the server is handling concurrently (this is what was timing out
        # unrelated requests at the 30s HTTP timeout while a large git-blame
        # upload was still "running" in the background). Running it in a
        # worker thread via asyncio.to_thread() keeps the event loop free.
        blame_index = None
        if self.git_blame_enabled:
            try:
                def _extract_and_blame():
                    _wt_files, loose_objects_raw, refs_text, packs_raw, _skipped = extract_repo(
                        zip_bytes,
                        max_total_uncompressed_bytes=self.max_total_uncompressed_bytes,
                        max_file_count=self.max_file_count,
                        max_file_size_bytes=self.max_file_size_bytes,
                        max_depth=self.max_depth,
                    )
                    return build_blame_index(
                        loose_objects_raw, refs_text, packs_raw,
                        max_commits=self.max_blame_commits,
                    )

                blame_index = await asyncio.to_thread(_extract_and_blame)
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("code_audit git-blame extraction failed, continuing without it: %s", exc)
                blame_index = None

        await report("scanning", 0.35)
        result = CodeAuditResult()
        all_findings: List[CodeAuditFinding] = []
        language_counts: Counter = Counter()

        # Per-file regex/AST scanning across up to max_file_count (default
        # 5000) files is synchronous CPU-bound work with no await points -
        # same event-loop-blocking concern as the git-blame extraction
        # above, just less extreme. Runs in a worker thread; progress
        # snapshots are collected into a plain list from inside the thread
        # (no direct DB/asyncio calls from a worker thread) and reported
        # back on the event loop after the thread completes.
        def _scan_files():
            findings: List[CodeAuditFinding] = []
            stats: List[FileStat] = []
            counts: Counter = Counter()
            total = max(1, len(files))
            progress_snapshots: List[float] = []
            for idx, f in enumerate(files):
                file_findings = self.scanner.scan_file(f)
                suffix = PurePosixPath(f.path).suffix.lower()
                if suffix == ".py":
                    file_findings.extend(self.ast_scanner.scan_file(f))
                if blame_index:
                    attribution = blame_index.get(f.path)
                    if attribution:
                        for finding in file_findings:
                            finding.evidence = {
                                **finding.evidence,
                                "git_blame": {
                                    "commit_sha": attribution.commit_sha,
                                    "author": attribution.author,
                                    "date": attribution.author_date,
                                    "message": attribution.message,
                                },
                            }
                findings.extend(file_findings)
                counts[_LANGUAGE_BY_SUFFIX.get(suffix, suffix or "other")] += 1
                stats.append(FileStat(
                    path=f.path, extension=suffix, size_bytes=f.size_bytes,
                    finding_count=len(file_findings),
                ))
                if idx % 25 == 0:
                    progress_snapshots.append(0.35 + 0.45 * (idx / total))
            return findings, stats, counts, progress_snapshots

        all_findings, file_stats, language_counts, progress_snapshots = await asyncio.to_thread(_scan_files)
        result.file_stats = file_stats
        # Progress snapshots were collected during the threaded scan (which
        # can't safely call back into asyncio itself); replay the last one
        # so pollers see the scan reached near-complete before aggregation.
        if progress_snapshots:
            await report("scanning", progress_snapshots[-1])

        # Whole-project analysis (import graph, entrypoints, reachability) is also CPU-bound,
        # so it runs off the event loop for the same reason as the per-file scan above.
        index, intel_findings = await asyncio.to_thread(self._intel_pass, files)
        if blame_index:
            for finding in intel_findings:
                attribution = blame_index.get(finding.file)
                if attribution:
                    finding.evidence = {**finding.evidence, "git_blame": {
                        "commit_sha": attribution.commit_sha, "author": attribution.author,
                        "date": attribution.author_date, "message": attribution.message}}
        all_findings.extend(intel_findings)
        all_findings.extend(self._scan_workflow_gaps(files))

        await report("aggregating", 0.85)
        self._apply_low_noise_triage(all_findings)
        # Detectors propose; the verifier may only demote. "confirmed" survives only with verified proof.
        verify_findings(index, all_findings)

        truncated = len(all_findings) > self.max_findings
        if truncated:
            all_findings = all_findings[: self.max_findings]

        # Confirmed first, then needs_review, then suppressed; severity within a tier.
        tier_rank = {"confirmed": 0, "needs_review": 1, "suppressed": 2}
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(key=lambda f: (tier_rank.get(f.confidence_tier, 3), sev_rank.get(f.severity, 5), f.file, f.line))

        # Counts and scores describe only findings a reviewer is actually
        # shown; suppressed keyword signals stay in the raw list for export.
        visible = [f for f in all_findings if f.confidence_tier != "suppressed"]
        result.findings = all_findings
        result.files_scanned = len(files)
        result.files_skipped = files_skipped
        result.truncated = truncated
        result.language_breakdown = dict(language_counts)
        result.counts_by_category = dict(Counter(f.category for f in visible))
        result.counts_by_severity = dict(Counter(f.severity for f in visible))
        result.review_buckets = {
            "confirmed": sum(1 for f in all_findings if f.confidence_tier == "confirmed"),
            "needs_review": sum(1 for f in all_findings if f.confidence_tier == "needs_review"),
            "suppressed": sum(1 for f in all_findings if f.confidence_tier == "suppressed"),
        }
        result.summary = self._build_summary(result)
        result.honesty_score = self._calculate_honesty_score(result)
        result.honesty_band = self._score_band(result.honesty_score)
        result.git_history_available = blame_index is not None
        result.file_trust_scores = self._calculate_file_trust_scores(result)
        visible_per_file = Counter(f.file for f in visible)
        for stat in result.file_stats:
            stat.finding_count = visible_per_file.get(stat.path, 0)
            trust = result.file_trust_scores.get(stat.path)
            if trust:
                stat.trust_score = trust["trust_score"]
                stat.trust_band = trust["trust_band"]

        await report("complete", 1.0)
        finding_dicts = [
            {
                "category": f.category, "rule_id": f.rule_id, "file": f.file,
                "line": f.line, "severity": f.severity, "description": f.description,
                "snippet": f.snippet, "evidence": f.evidence,
                "detection_method": f.detection_method,
                "evidence_strength": f.evidence_strength,
                "confidence_score": f.confidence_score,
                "confidence_tier": f.confidence_tier,
                "review_bucket": f.review_bucket,
                "noise_reasons": f.noise_reasons,
                "validation_tags": f.validation_tags,
            }
            for f in result.findings
        ]
        evidence_cards = self._build_evidence_cards(finding_dicts)

        base_results = {
            "filename": filename,
            "source_type": "zip_source",
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "truncated": result.truncated,
            "language_breakdown": result.language_breakdown,
            "counts_by_category": result.counts_by_category,
            "counts_by_severity": result.counts_by_severity,
            "review_buckets": result.review_buckets,
            "summary": result.summary,
            "honesty_score": result.honesty_score,
            "honesty_band": result.honesty_band,
            "git_history_available": result.git_history_available,
            "file_trust_scores": result.file_trust_scores,
            "findings": finding_dicts,
            "file_stats": [
                {"path": s.path, "extension": s.extension, "size_bytes": s.size_bytes,
                 "trust_score": s.trust_score, "trust_band": s.trust_band,
                 "finding_count": s.finding_count}
                for s in result.file_stats
            ],
            "evidence_cards": evidence_cards,
            "workbook_tables": self._build_review_tables(result, evidence_cards),
            # What the static analysis could and could not see - so a reviewer knows how far to
            # trust dead-code claims (e.g. no entrypoints found => file-level analysis was skipped).
            "analysis_coverage": getattr(self, "_coverage", {}),
            "verification_summary": dict(Counter(
                (f["evidence"].get("verification") or {}).get("verdict", "none") for f in finding_dicts
                if f["confidence_tier"] != "suppressed")),
        }
        return enrich_code_audit_results(base_results, zip_bytes)

    def _scan_workflow_gaps(self, files: List[ExtractedFile]) -> List[CodeAuditFinding]:
        out: List[CodeAuditFinding] = []
        paths = {f.path for f in files}
        generated_count = sum(1 for p in paths if p.startswith("generated_files/") or p.startswith("generated_files\\"))
        root_src_count = sum(1 for p in paths if p.startswith("src/") or p.startswith("ui/src/") or p.startswith("api/"))
        if generated_count > 20 and root_src_count < max(5, generated_count * 0.05):
            out.append(CodeAuditFinding(
                category="workflow_gap",
                rule_id="generated_artifact_layout",
                file="repository layout",
                line=0,
                severity="high",
                description="Main implementation appears concentrated under generated_files while root app folders are sparse",
                snippet=f"generated_files source files={generated_count}; root src/ui/api files={root_src_count}",
                evidence={"generated_files_count": generated_count, "root_app_file_count": root_src_count},
                detection_method="pattern",
            ))

        for f in files:
            if path_kind(f.path) != PRODUCTION:
                continue  # tests/docs/examples legitimately use in-memory stores, demo flags and TODO configs
            content_lower = f.content.lower()
            path_lower = f.path.lower()
            lines = f.content.splitlines()
            # A real declaration/instantiation, not the word in a comment, string or doc.
            if "inmemoryrepository" in path_lower or _INMEMORY_USE_RE.search(f.content):
                out.append(CodeAuditFinding(
                    category="workflow_gap",
                    rule_id="in_memory_persistence",
                    file=f.path,
                    line=1,
                    severity="high",
                    description="Repository/persistence layer uses in-memory fallback storage",
                    snippet=next((line.strip() for line in lines if "InMemoryRepository" in line), f.path),
                    evidence={"risk": "Data will not persist across process restart; production DB workflow is incomplete."},
                ))
            # Real usage in JS/TS source only (a regex over the lowercased text also matched this
            # very rule's own string literals when auditing a code-audit tool).
            if path_lower.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte")) and (
                    _DEMO_BACKEND_RE.search(f.content) or "mockserver" in PurePosixPath(path_lower).name):
                out.append(CodeAuditFinding(
                    category="workflow_gap",
                    rule_id="mock_backed_frontend",
                    file=f.path,
                    line=self._first_line_number(lines, ("VITE_DEMO_MODE", "mockServer", "mockAdapter")),
                    severity="high",
                    description="Frontend/API path can run against demo/mock responses instead of real backend workflows",
                    snippet=self._first_matching_line(lines, ("VITE_DEMO_MODE", "mockServer", "mockAdapter")),
                    evidence={"risk": "UI may look complete while core backend/API workflow is not exercised."},
                ))
            # Placeholder config = the generator's marker text, or a TODO in a file with no real
            # `key=value` setting at all. A TODO comment beside real settings is not a placeholder.
            real_settings = [ln for ln in lines if ln.strip() and not ln.strip().startswith(("#", "//", "!"))
                             and _CONFIG_KEY_LINE_RE.match(ln)]
            if path_lower.endswith("application.properties") and (
                    "implement this file" in content_lower or ("todo" in content_lower and not real_settings)):
                out.append(CodeAuditFinding(
                    category="workflow_gap",
                    rule_id="runtime_config_placeholder",
                    file=f.path,
                    line=self._first_line_number(lines, ("TODO", "Implement this file")),
                    severity="high",
                    description="Runtime configuration is a generated TODO/placeholder",
                    snippet=self._first_matching_line(lines, ("TODO", "Implement this file")),
                    evidence={"risk": "Database, auth, queues, ports, and profiles may not be configured for a real run."},
                ))
            if path_lower.endswith(".java") and "controller" in PurePosixPath(path_lower).name:
                has_mapping = any(marker in f.content for marker in ("@GetMapping", "@PostMapping", "@PutMapping", "@DeleteMapping", "@PatchMapping", "@RequestMapping"))
                is_controller_class = "@RestController" in f.content or "@Controller" in f.content
                if is_controller_class and not has_mapping:
                    out.append(CodeAuditFinding(
                        category="workflow_gap",
                        rule_id="controller_without_endpoint_mapping",
                        file=f.path,
                        line=self._first_line_number(lines, ("No endpoints", "class ", "public class")),
                        severity="medium",
                        description="Controller-like Java class has no HTTP endpoint mapping",
                        snippet=self._first_matching_line(lines, ("No endpoints", "public class", "class ")),
                        evidence={"risk": "Documented workflow may not be reachable through a real API endpoint."},
                    ))
        # Each rule above matches a concrete, named construct (a class, a
        # config key, an annotation set) - specific, but intent still needs
        # a reviewer, so none of these is self-proving.
        for finding in out:
            finding.evidence_strength = "strong"
        return out

    def _first_matching_line(self, lines: List[str], markers: tuple) -> str:
        lowered = [marker.lower() for marker in markers]
        for line in lines:
            if any(marker in line.lower() for marker in lowered):
                return line.strip()[:200]
        return ""

    def _first_line_number(self, lines: List[str], markers: tuple) -> int:
        lowered = [marker.lower() for marker in markers]
        for idx, line in enumerate(lines):
            if any(marker in line.lower() for marker in lowered):
                return idx + 1
        return 0

    def _build_evidence_cards(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        cards: List[Dict[str, Any]] = []
        for idx, finding in enumerate(findings, start=1):
            if finding.get("review_bucket") == "suppressed":
                continue
            if finding.get("severity") == "info":
                continue
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            enriched = dict(finding)
            enriched["rule_id"] = enriched.get("rule_id") or f"native:{idx:03d}"
            enriched["evidence"] = {
                **evidence,
                "finding_id": f"F-{idx:03d}",
                "impact": self._impact_for_finding(finding),
                "poc_step": self._poc_step_for_finding(finding),
                "expected_poc_result": self._expected_result_for_finding(finding),
                "fix_direction": self._fix_direction_for_finding(finding),
            }
            cards.append(enriched)
        return cards[:300]

    def _build_review_tables(self, result: CodeAuditResult, evidence_cards: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        evidence_rows = []
        for card in evidence_cards[:500]:
            evidence = card.get("evidence") if isinstance(card.get("evidence"), dict) else {}
            evidence_rows.append({
                "ID": evidence.get("finding_id", card.get("rule_id", "")),
                "Area": card.get("category", ""),
                "Finding": card.get("description", ""),
                "Severity": card.get("severity", ""),
                "Evidence File": card.get("file", ""),
                "Line(s)": str(card.get("line") or ""),
                "Evidence Snippet": card.get("snippet", ""),
                "Impact": evidence.get("impact", ""),
                "POC Verification Step": evidence.get("poc_step", ""),
                "Expected POC Result": evidence.get("expected_poc_result", ""),
                "Fix Direction": evidence.get("fix_direction", ""),
            })

        top_files = sorted(
            result.file_stats,
            key=lambda stat: (-(stat.finding_count or 0), stat.path),
        )[:100]
        file_rows = [
            {
                "File": stat.path,
                "Findings": str(stat.finding_count),
                "Trust Score": "" if stat.trust_score is None else str(stat.trust_score),
                "Trust Band": stat.trust_band or "",
            }
            for stat in top_files
            if stat.finding_count
        ]
        summary_rows = [
            {"Metric": "Files scanned", "Value": str(result.files_scanned)},
            {"Metric": "Findings", "Value": str(len(result.findings))},
            {"Metric": "Honesty score", "Value": str(result.honesty_score)},
            {"Metric": "Honesty band", "Value": result.honesty_band},
            {"Metric": "Review buckets", "Value": str(result.review_buckets)},
        ]
        return [
            {
                "sheet": "Evidence POC Detailed",
                "headers": ["ID", "Area", "Finding", "Severity", "Evidence File", "Line(s)", "Evidence Snippet", "Impact", "POC Verification Step", "Expected POC Result", "Fix Direction"],
                "rows": evidence_rows,
                "row_count": len(evidence_rows),
            },
            {
                "sheet": "Workflow/File Risk Review",
                "headers": ["File", "Findings", "Trust Score", "Trust Band"],
                "rows": file_rows,
                "row_count": len(file_rows),
            },
            {
                "sheet": "Executive Summary",
                "headers": ["Metric", "Value"],
                "rows": summary_rows,
                "row_count": len(summary_rows),
            },
        ]

    def _impact_for_finding(self, finding: Dict[str, Any]) -> str:
        category = str(finding.get("category", ""))
        rule = str(finding.get("rule_id", ""))
        if category == "workflow_gap":
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            return str(evidence.get("risk") or "Core workflow may be incomplete or demo-only.")
        if category == "possible_hardcoded_secret":
            return "Credential material may be exposed in source control or bundled artifacts."
        if category in {"possible_stub", "incomplete_marker"}:
            return "Advertised behavior may be incomplete or not production-ready."
        if category == "possible_mock":
            return "Feature may be demo-backed or placeholder-driven unless manually verified."
        if category == "possible_orphaned_code":
            return "Unreachable or unused code adds maintenance cost and can hide stale logic, but it does not change runtime behaviour."
        if category == "possible_fabricated_verdict":
            return "Pass/fail/security results may be synthetic rather than evidence-based."
        return "Needs manual review with the referenced file and line."

    def _poc_step_for_finding(self, finding: Dict[str, Any]) -> str:
        file = finding.get("file", "")
        line = finding.get("line") or 0
        snippet = str(finding.get("snippet") or "").replace('"', '\\"')
        if line:
            return f"Open {file}:{line} and verify the referenced code path/snippet."
        if snippet:
            return f"Search repository for \"{snippet[:80]}\" and inspect the surrounding implementation."
        return f"Inspect {file} and verify whether the workflow is implemented end-to-end."

    def _expected_result_for_finding(self, finding: Dict[str, Any]) -> str:
        if finding.get("confidence_tier") == "confirmed":
            return "The referenced code itself demonstrates the issue; no further context is needed."
        return "Reviewer confirms or rejects the finding after reading the surrounding code and call sites."

    def _fix_direction_for_finding(self, finding: Dict[str, Any]) -> str:
        category = str(finding.get("category", ""))
        rule = str(finding.get("rule_id", ""))
        if rule == "in_memory_persistence":
            return "Replace temporary storage with database-backed repositories and migration/integration tests."
        if rule == "mock_backed_frontend":
            return "Gate demo mode clearly and wire production UI paths to real backend APIs."
        if rule == "runtime_config_placeholder":
            return "Add real environment profiles for database, auth, queues, ports, and production secrets management."
        if rule == "controller_without_endpoint_mapping":
            return "Implement the missing endpoint mapping and connect it to the real workflow/service."
        if category == "possible_hardcoded_secret":
            return "Remove secret from source, rotate it, and load through a secret manager or environment variable."
        if category in {"possible_stub", "incomplete_marker"}:
            return "Complete the implementation and add tests proving the workflow behavior."
        if category == "possible_orphaned_code":
            return "Delete the dead code (or wire it in if it was meant to run); confirm with the listed `checked` items first."
        if category == "possible_mock":
            return "Replace the fabricated data with the real backend/service call, or gate it behind an explicit dev-only flag that is off in production."
        return "Review, either remediate or document why the evidence is acceptable."

    def _intel_pass(self, files: List[ExtractedFile]):
        """Whole-project analysis: build the index once, then run dead-code and mock/dummy detectors."""
        index = ProjectIndex(files)
        findings: List[CodeAuditFinding] = []
        if self.orphan_detection_enabled:
            findings.extend(find_dead_code(index))
        findings.extend(find_mock_and_dummy(index))
        self._coverage = {
            "entrypoints_found": len(index.roots),
            "import_edges": sum(len(v) for v in index.edges.values()),
            "dynamic_import_sites": len(index.dynamic_sites),
            "file_level_dead_code_analysis": index.has_roots and self.orphan_detection_enabled,
            "packaging_metadata_present": index.has_packaging_metadata,
        }
        return index, findings

    def _apply_low_noise_triage(self, findings: List[CodeAuditFinding]) -> None:
        """
        Baseline tier from the detector's own evidence: a keyword match can never be promoted to
        "confirmed" no matter how severe its category sounds. Path/reachability/dynamic-loading
        demotions are applied afterwards by verifier.verify_findings(), which is the only place
        allowed to lower a tier further (and the only place that checks a "confirmed" is verified).
        """
        strength_to_tier = {"proof": "confirmed", "strong": "needs_review", "weak": "suppressed"}
        for finding in findings:
            tags = [f"evidence:{finding.evidence_strength}", f"method:{finding.detection_method}"]
            noise = ["keyword_or_heuristic_signal"] if finding.evidence_strength == "weak" else []
            finding.noise_reasons = sorted(set(noise))
            finding.validation_tags = sorted(set(tags))
            set_tier(finding, strength_to_tier.get(finding.evidence_strength, "suppressed"))

    def _build_summary(self, result: CodeAuditResult) -> str:
        cat = result.counts_by_category
        parts = []
        if cat.get("possible_hardcoded_secret"):
            parts.append(f"{cat['possible_hardcoded_secret']} possible hardcoded secret(s)")
        if cat.get("possible_stub"):
            parts.append(f"{cat['possible_stub']} likely stub(s)")
        if cat.get("possible_fabricated_verdict"):
            parts.append(f"{cat['possible_fabricated_verdict']} possible fabricated-verdict pattern(s)")
        if cat.get("external_llm_usage"):
            parts.append(f"{cat['external_llm_usage']} external LLM API reference(s)")
        if cat.get("possible_mock"):
            parts.append(f"{cat['possible_mock']} mock/dummy/fake-data finding(s) in production code")
        if cat.get("possible_orphaned_code"):
            parts.append(f"{cat['possible_orphaned_code']} dead-code finding(s)")
        if not parts:
            return f"Scanned {result.files_scanned} files, no honesty-audit findings."
        return f"Scanned {result.files_scanned} files: " + "; ".join(parts) + "."

    def _calculate_honesty_score(self, result: CodeAuditResult) -> int:
        """
        0-100, higher = cleaner. Deterministic weighted-penalty formula:
        - high severity findings (e.g. hardcoded secrets) cost the most,
          info severity (e.g. LLM usage disclosure, TODOs) barely moves it.
        - penalty is normalized against files_scanned so a large repo with
          a handful of findings isn't unfairly tanked relative to a tiny one.
        """
        # Only confirmed findings move the score; unverified signals must not.
        raw_penalty = sum(
            _SEVERITY_WEIGHTS.get(f.severity, 1.0)
            for f in result.findings if f.confidence_tier == "confirmed"
        )
        scale = max(1.0, result.files_scanned / 20)
        penalty = raw_penalty / scale
        score = 100.0 - penalty
        return max(0, min(100, round(score)))

    def _score_band(self, score: int) -> str:
        if score >= 90:
            return "clean"
        if score >= 70:
            return "minor concerns"
        if score >= 40:
            return "notable concerns"
        return "significant concerns"

    def _calculate_file_trust_scores(self, result: CodeAuditResult) -> Dict[str, Dict[str, Any]]:
        """
        Per-file extension of _calculate_honesty_score()'s exact formula
        (same severity_weights, same size-scale normalization), scoped to
        one file's findings instead of the whole tree - deterministic, not
        a new/different scoring model, so the two scores stay directly
        comparable (a file at trust_score 100 with honesty_score 100 for
        the whole run means "this file contributed nothing to the penalty").
        Lets a reviewer immediately see which files need attention first,
        rather than only a single tree-wide number.
        """
        by_file: Dict[str, List[CodeAuditFinding]] = {}
        for finding in result.findings:
            if finding.confidence_tier != "confirmed":
                continue
            by_file.setdefault(finding.file, []).append(finding)

        out: Dict[str, Dict[str, Any]] = {}
        for path, findings in by_file.items():
            severity_counts = Counter(f.severity for f in findings)
            raw_penalty = sum(
                _SEVERITY_WEIGHTS.get(sev, 1.0) * count
                for sev, count in severity_counts.items()
            )
            # Single-file scale: unlike the tree-wide score (normalized by
            # files_scanned/20), one file's own finding count already is
            # its scale - a file with many findings relative to its own
            # size should be penalized more, not diluted by the rest of
            # the tree the way the overall honesty_score is.
            score = max(0, min(100, round(100.0 - raw_penalty)))
            top_categories = [c for c, _ in Counter(f.category for f in findings).most_common(3)]
            out[path] = {
                "trust_score": score,
                "trust_band": self._score_band(score),
                "top_categories": top_categories,
            }
        return out
