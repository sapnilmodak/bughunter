"""
Secrets Scan Engine - Orchestrates working-tree + (optional) git-history
secrets scanning over an uploaded repository zip.

Stages (reported via progress_callback): validating -> extracting ->
scanning_working_tree -> parsing_git_history -> scanning_git_history ->
aggregating -> complete.
"""

from collections import Counter
from typing import Any, Callable, Dict, List, Optional

from siorf.secrets_scan.git_objects import GitObjectStore, PackFile, load_loose_objects
from siorf.secrets_scan.git_walker import (
    collect_unique_blobs, resolve_head_shas, walk_commits,
)
from siorf.secrets_scan.models import FileStat, SecretFinding, SecretsScanResult
from siorf.secrets_scan.rules import scan_content, scan_filename
from siorf.finding_validation.proof import build_proof
from siorf.secrets_scan.tree_walker import extract_repo
from siorf.utils.logger import Logger
from siorf.utils.scoring import score_to_band

logger = Logger.get_logger(__name__)

ProgressCallback = Optional[Callable[[str, float], None]]

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SEVERITY_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.1}


class SecretsScanEngine:
    """
    Scans an uploaded repository zip's working-tree files for secrets, and
    (if a .git directory is present) walks commit history to catch secrets
    that were committed and later removed - a plain working-tree scan
    would miss those entirely.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)

        self.max_total_uncompressed_bytes = int(
            self.config.get("max_total_uncompressed_bytes", 300 * 1024 * 1024)
        )
        self.max_file_count = int(self.config.get("max_file_count", 10000))
        self.max_file_size_bytes = int(self.config.get("max_file_size_bytes", 5 * 1024 * 1024))
        self.max_depth = int(self.config.get("max_depth", 20))
        self.max_findings = int(self.config.get("max_findings", 5000))
        self.include_git_history = bool(self.config.get("include_git_history", True))
        self.max_commits_scanned = int(self.config.get("max_commits_scanned", 2000))
        self.max_blobs_scanned = int(self.config.get("max_blobs_scanned", 20000))
        self.max_tree_entries_per_commit = int(
            self.config.get("max_tree_entries_per_commit", 20000)
        )
        # Optional gitleaks pass (industry-standard secret scanner with its own
        # embedded ruleset + native git-history walk). On when the binary is
        # present and enabled; merged with the native regex+entropy findings.
        self.use_gitleaks = bool(self.config.get("use_gitleaks", False))
        self.gitleaks_timeout_seconds = float(self.config.get("gitleaks_timeout_seconds", 1800.0))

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

        report("extracting", 0.1)
        working_tree_files, loose_objects_raw, refs_text, packs_raw, files_skipped = extract_repo(
            zip_bytes,
            max_total_uncompressed_bytes=self.max_total_uncompressed_bytes,
            max_file_count=self.max_file_count,
            max_file_size_bytes=self.max_file_size_bytes,
            max_depth=self.max_depth,
        )

        result = SecretsScanResult()
        all_findings: List[SecretFinding] = []

        report("scanning_working_tree", 0.2)
        total_wt = max(1, len(working_tree_files))
        for idx, f in enumerate(working_tree_files):
            findings = self._scan_working_tree_file(f.path, f.content)
            all_findings.extend(findings)
            result.file_stats.append(FileStat(
                path=f.path, size_bytes=f.size_bytes, finding_count=len(findings),
            ))
            if idx % 50 == 0:
                report("scanning_working_tree", 0.2 + 0.3 * (idx / total_wt))

        result.files_scanned = len(working_tree_files)
        result.files_skipped = files_skipped

        has_git = bool(loose_objects_raw) or bool(refs_text) or bool(packs_raw)
        if has_git and self.include_git_history:
            report("parsing_git_history", 0.55)
            history_findings = self._scan_git_history(
                loose_objects_raw, refs_text, packs_raw, result,
            )
            all_findings.extend(history_findings)
            result.git_history_scanned = True

        gitleaks_meta: Optional[Dict[str, Any]] = None
        if self.use_gitleaks:
            report("gitleaks", 0.85)
            gitleaks_meta = self._run_gitleaks(zip_bytes, all_findings)

        report("aggregating", 0.92)

        truncated = len(all_findings) > self.max_findings
        if truncated:
            all_findings = all_findings[: self.max_findings]

        result.findings = all_findings
        result.truncated = truncated
        result.counts_by_category = dict(Counter(f.category for f in all_findings))
        result.counts_by_severity = dict(Counter(f.severity for f in all_findings))
        result.counts_by_source = dict(Counter(f.source for f in all_findings))
        result.summary = self._build_summary(result)
        result.risk_score = self._calculate_risk_score(result)
        result.risk_band = score_to_band(result.risk_score)

        report("complete", 1.0)

        out = self._serialize(result, filename)
        out["gitleaks"] = gitleaks_meta
        return out

    def _run_gitleaks(
        self, zip_bytes: bytes, all_findings: List[SecretFinding],
    ) -> Dict[str, Any]:
        """Run the optional gitleaks pass and merge its findings (deduped
        against native findings on the same file+line)."""
        try:
            from siorf.secrets_scan.gitleaks_adapter import run_gitleaks_scan
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("gitleaks adapter import failed: %s", exc)
            return {"available": False, "reason": str(exc)}

        result = run_gitleaks_scan(
            zip_bytes, config={"timeout_seconds": self.gitleaks_timeout_seconds},
        )
        raw_findings = result.get("findings") or []
        seen = {(f.file, f.line) for f in all_findings}
        added = 0
        for rf in raw_findings:
            key = (rf.get("file", ""), int(rf.get("line") or 0))
            if key in seen:
                continue
            seen.add(key)
            all_findings.append(SecretFinding(
                rule_id=str(rf.get("rule_id") or "gitleaks"),
                category=str(rf.get("category") or "gitleaks"),
                file=str(rf.get("file") or ""),
                line=int(rf.get("line") or 0),
                severity=str(rf.get("severity") or "high"),
                description=str(rf.get("description") or ""),
                redacted_snippet=str(rf.get("redacted_snippet") or ""),
                confidence=str(rf.get("confidence") or "high"),
                source=str(rf.get("source") or "working_tree"),
                commit_sha=rf.get("commit_sha"),
                commit_date=rf.get("commit_date"),
                author=rf.get("author"),
            ))
            added += 1
        # Return meta without the (already-merged) findings list.
        return {
            "available": result.get("available", False),
            "version": result.get("version"),
            "git_history": result.get("git_history"),
            "reason": result.get("reason"),
            "error": result.get("error"),
            "findings_merged": added,
            "findings_total": len(raw_findings),
        }

    def _scan_working_tree_file(self, path: str, content: bytes) -> List[SecretFinding]:
        findings: List[SecretFinding] = []
        filename_finding = scan_filename(path)
        if filename_finding:
            findings.append(filename_finding)

        text = self._try_decode(content)
        if text is not None:
            findings.extend(scan_content(path, text))
        return findings

    def _try_decode(self, content: bytes) -> Optional[str]:
        # A crude but cheap binary-content guard: if the first 8KB contains a
        # NUL byte, treat it as binary and skip line-based regex scanning
        # (the filename-based check above still covers common key/cert
        # extensions for these files).
        #
        # Size cap applies here too - working-tree files are already bounded
        # by max_file_size_bytes at extraction time (tree_walker.extract_repo),
        # but git-history blobs come from the object store (loose objects or
        # a delta-reconstructed packfile object) and never pass through that
        # per-entry check, so this is the one place both paths are guaranteed
        # to funnel through before a full decode+regex-scan pass.
        if len(content) > self.max_file_size_bytes:
            return None
        sample = content[:8192]
        if b"\x00" in sample:
            return None
        try:
            return content.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return content.decode("utf-8", errors="replace")

    def _scan_git_history(
        self,
        loose_objects_raw: Dict[str, bytes],
        refs_text: Dict[str, str],
        packs_raw: Dict[str, tuple],
        result: SecretsScanResult,
    ) -> List[SecretFinding]:
        findings: List[SecretFinding] = []

        loose_objects = load_loose_objects(loose_objects_raw)
        result.loose_objects_parsed = len(loose_objects)

        packs: List[PackFile] = []
        for name, (pack_bytes, idx_bytes) in packs_raw.items():
            try:
                packs.append(PackFile(pack_bytes, idx_bytes))
            except ValueError as exc:
                self.logger.warning("Failed to parse packfile %s: %s", name, exc)
        result.packfiles_parsed = len(packs)

        store = GitObjectStore(loose_objects, packs)

        head_shas = resolve_head_shas(refs_text, refs_text.get("HEAD"))
        if not head_shas:
            return findings

        commits = walk_commits(store, head_shas, self.max_commits_scanned)
        result.commits_scanned = len(commits)
        if not commits:
            return findings

        blob_paths = collect_unique_blobs(
            store, commits, self.max_blobs_scanned, self.max_tree_entries_per_commit,
        )
        result.blobs_scanned = len(blob_paths)

        commit_by_blob_hint = commits[0] if commits else None

        for blob_sha, paths in blob_paths.items():
            obj = store.get(blob_sha)
            if obj is None or obj.type != "blob":
                continue
            text = self._try_decode(obj.data)
            if text is None:
                continue
            display_path = paths[0] if paths else blob_sha
            for finding in scan_content(display_path, text):
                finding.source = "git_history"
                finding.commit_sha = commit_by_blob_hint.sha if commit_by_blob_hint else None
                finding.commit_date = (
                    commit_by_blob_hint.committer_date if commit_by_blob_hint else None
                )
                finding.author = commit_by_blob_hint.author if commit_by_blob_hint else None
                findings.append(finding)

        return findings

    def _build_summary(self, result: SecretsScanResult) -> str:
        history_note = ""
        if result.git_history_scanned:
            history_note = (
                f" Git history: {result.commits_scanned} commits, "
                f"{result.blobs_scanned} unique blobs scanned "
                f"({result.loose_objects_parsed} loose objects, "
                f"{result.packfiles_parsed} packfile(s))."
            )
        if not result.findings:
            return (
                f"Scanned {result.files_scanned} working-tree files, no secrets found."
                f"{history_note}"
            )
        cat = result.counts_by_category
        parts = [f"{count} {category.replace('_', ' ')}" for category, count in cat.items()]
        return (
            f"Scanned {result.files_scanned} working-tree files: "
            + "; ".join(parts) + f".{history_note}"
        )

    def _provider_validation_for(self, finding: SecretFinding) -> Dict[str, Any]:
        """Attach offline/live validation metadata without fabricating success."""
        try:
            from siorf.secret_probe.validator import (
                is_live_validation_enabled,
                resolve_live_provider,
            )

            mapped = resolve_live_provider(finding.rule_id)
            provider = mapped or finding.category
            # Regex-matched provider rules already passed offline shape detection.
            # Live probes need SIORF_SECRETS_LIVE_VALIDATE + raw secret input
            # (see run_secret_validator); scan results only keep redacted snippets.
            live_enabled = is_live_validation_enabled()
            supported = mapped is not None
            if not supported:
                live_status = "unsupported"
            elif not live_enabled:
                live_status = "skipped_disabled"
            else:
                live_status = "skipped_no_secret"
            return {
                "provider": provider,
                "offline_shape_validated": supported or finding.rule_id != "high_entropy_assignment",
                "live_validation_supported": supported,
                "live_status": live_status,
                "detail": (
                    "No gated live validator for this rule."
                    if not supported
                    else (
                        "Set SIORF_SECRETS_LIVE_VALIDATE=true and use secret-validator "
                        "with raw secret input for live provider checks."
                        if not live_enabled
                        else "Raw secret not retained in scan results; use secret-validator for live checks."
                    )
                ),
                "revocation_required": finding.severity in {"critical", "high"},
            }
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("provider_validation attach failed: %s", exc)
            return {
                "provider": finding.category,
                "offline_shape_validated": False,
                "live_validation_supported": False,
                "live_status": "error",
                "detail": str(exc)[:200],
                "revocation_required": finding.severity in {"critical", "high"},
            }

    def _calculate_risk_score(self, result: SecretsScanResult) -> int:
        raw_penalty = sum(
            _SEVERITY_WEIGHTS.get(sev, 1.0) * count
            for sev, count in result.counts_by_severity.items()
        )
        scale = max(1.0, result.files_scanned / 20)
        penalty = raw_penalty / scale
        score = 100.0 - penalty
        return max(0, min(100, round(score)))

    def _serialize(self, result: SecretsScanResult, filename: str) -> Dict[str, Any]:
        return {
            "filename": filename,
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "git_history_scanned": result.git_history_scanned,
            "commits_scanned": result.commits_scanned,
            "blobs_scanned": result.blobs_scanned,
            "packfiles_parsed": result.packfiles_parsed,
            "loose_objects_parsed": result.loose_objects_parsed,
            "truncated": result.truncated,
            "counts_by_category": result.counts_by_category,
            "counts_by_severity": result.counts_by_severity,
            "counts_by_source": result.counts_by_source,
            "summary": result.summary,
            "risk_score": result.risk_score,
            "risk_band": result.risk_band,
            "findings": [
                {
                    "rule_id": f.rule_id, "category": f.category, "file": f.file, "line": f.line,
                    "severity": f.severity, "description": f.description,
                    "redacted_snippet": f.redacted_snippet, "confidence": f.confidence,
                    "source": f.source, "commit_sha": f.commit_sha,
                    "commit_date": f.commit_date, "author": f.author,
                    "provider_validation": self._provider_validation_for(f),
                    "revocation_checklist": [
                        "Revoke or rotate the exposed credential in the provider console.",
                        "Remove the secret from the working tree and commit history.",
                        "Review access logs for use after exposure.",
                        "Add a prevention rule to CI or pre-commit scanning.",
                    ],
                    "proof": build_proof({
                        "rule_id": f.rule_id,
                        "file": f.file,
                        "line": f.line,
                        "severity": f.severity,
                        "description": f.description,
                        "confidence": f.confidence,
                        "evidence": {
                            "rule_id": f.rule_id,
                            "category": f.category,
                            "file": f.file,
                            "line": f.line,
                            "redacted_snippet": f.redacted_snippet,
                            "source": f.source,
                            "commit_sha": f.commit_sha,
                        },
                    }),
                }
                for f in sorted(
                    result.findings, key=lambda x: _SEVERITY_ORDER.get(x.severity, 0), reverse=True
                )
            ],
            "file_stats": [
                {"path": s.path, "size_bytes": s.size_bytes, "finding_count": s.finding_count}
                for s in result.file_stats
            ],
        }
