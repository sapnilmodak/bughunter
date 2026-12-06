"""UnifiedEngagementService - pulls findings from each module's own service
for a chosen set of already-run artifacts, normalizes them, and composes the
single gated attack-path plan (siorf/unified_engagement/planner.py).

It runs no engine and fires no exploit. It only reads results that modules
already persisted, exactly like
siorf/api/services/cross_module_attack_graph_service.py does for the
network-layer modules - this is the application-layer + binary + code
counterpart, assembled into one plan.

Access control: this service does not invent its own. Each sub-service keeps
the access check it already enforces; the router builds the right access
object from the authenticated user and passes it through:
  - recon       -> RecordAccess (``access``)
  - code audit  -> TenantScope  (``scope``)
  - DAST        -> ``requesting_user`` (ownership check inside ScanService)
  - binary      -> ownership enforced by the router before an id reaches here
A record the caller may not see simply contributes nothing, and is reported in
``sources`` as skipped, so "not permitted / not found" is distinguishable from
"found, nothing in it".
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from siorf.unified_engagement import normalizers as N
from siorf.unified_engagement.planner import build_unified_plan
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class UnifiedEngagementService:
    def __init__(self, db: Any, scan_service: Optional[Any] = None):
        self.db = db
        # DAST findings live behind ScanService, which needs the app
        # orchestrator; the router injects it. Left None, DAST sources are
        # skipped with a stated reason rather than guessed at.
        self.scan_service = scan_service
        self._recon = None
        self._binary = None
        self._code_audit = None

    # Lazily build the db-only sub-services (mirrors cross_module_*).
    def _recon_service(self):
        if self._recon is None:
            from siorf.api.services.recon_service import ReconService
            self._recon = ReconService(self.db)
        return self._recon

    def _binary_service(self):
        if self._binary is None:
            from siorf.api.services.binary_analysis_service import BinaryAnalysisService
            self._binary = BinaryAnalysisService(self.db)
        return self._binary

    def _code_audit_service(self):
        if self._code_audit is None:
            from siorf.api.services.code_audit_service import CodeAuditService
            self._code_audit = CodeAuditService(self.db)
        return self._code_audit

    async def assemble(
        self,
        engagement_id: str,
        sources: Dict[str, List[str]],
        *,
        requesting_user: Optional[Dict[str, Any]] = None,
        access: Optional[Any] = None,
        scope: Optional[Any] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """``sources`` maps a module to the artifact ids to combine::

            {
              "scan_ids":    [...],   # web DAST scans
              "recon_ids":   [...],   # recon runs
              "binary_ids":  [...],   # binary / APK analyses
              "audit_ids":   [...],   # code audits
            }

        Returns the unified plan (planner.build_unified_plan) with a
        ``sources`` list describing exactly what contributed.
        """
        sources = sources or {}
        all_findings: List[Dict[str, Any]] = []
        contributed: List[Dict[str, Any]] = []

        # --- Web application scan (DAST) ---
        for scan_id in sources.get("scan_ids") or []:
            if self.scan_service is None:
                contributed.append({"module": "dast", "scan_id": scan_id, "status": "skipped",
                                     "reason": "scan service not available in this context"})
                continue
            try:
                fs = await self.scan_service.get_findings(
                    scan_id, limit=100000, requesting_user=requesting_user
                )
            except Exception as e:  # noqa: BLE001
                logger.warning("unified: DAST scan %s read failed: %s", scan_id, e)
                contributed.append({"module": "dast", "scan_id": scan_id, "status": "error", "reason": str(e)})
                continue
            norm = N.normalize_dast_findings(fs or [], scan_id)
            all_findings.extend(norm)
            contributed.append({"module": "dast", "scan_id": scan_id,
                                "status": "included" if (fs or norm) else "empty",
                                "finding_count": len(norm)})

        # --- Recon ---
        for recon_id in sources.get("recon_ids") or []:
            full = await self._recon_service().get_scan(recon_id, access=access)
            if not full:
                contributed.append({"module": "recon", "recon_id": recon_id, "status": "not_found_or_denied"})
                continue
            norm = N.normalize_recon_findings(full.get("results") or {})
            all_findings.extend(norm)
            contributed.append({"module": "recon", "recon_id": recon_id, "status": "included",
                                "finding_count": len(norm)})

        # --- Binary / APK analysis ---
        for analysis_id in sources.get("binary_ids") or []:
            full = await self._binary_service().get_analysis(analysis_id)
            if not full:
                contributed.append({"module": "binary_analysis", "analysis_id": analysis_id, "status": "not_found"})
                continue
            norm = N.normalize_binary_findings(full.get("results") or {}, analysis_id)
            all_findings.extend(norm)
            contributed.append({"module": "binary_analysis", "analysis_id": analysis_id, "status": "included",
                                "finding_count": len(norm)})

        # --- Code audit ---
        for audit_id in sources.get("audit_ids") or []:
            full = await self._code_audit_service().get_audit(audit_id, scope=scope)
            if not full:
                contributed.append({"module": "code_audit", "audit_id": audit_id, "status": "not_found_or_denied"})
                continue
            norm = N.normalize_code_audit_findings(full.get("results") or {}, audit_id)
            all_findings.extend(norm)
            contributed.append({"module": "code_audit", "audit_id": audit_id, "status": "included",
                                "finding_count": len(norm)})

        plan = build_unified_plan(engagement_id, all_findings, config=config)
        plan["sources"] = contributed
        return plan
