"""
Triage - Optional LLM-assisted scoring (disabled by default)
"""

from typing import Any, Dict, List, Optional
from siorf.utils.logger import Logger
from siorf.config import get_config


class Triage:
    """
    Optional triage scoring for findings.
    """

    def __init__(self, config: Dict[str, Any]):
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.enabled = self.config.get("enabled", False)
        self.llm_enabled = self.config.get("llm_enabled", False)

        # Load confidence defaults from config
        global_config = get_config()
        confidence_defaults = global_config.get("detection.confidence_defaults", {})
        self.disabled_score = confidence_defaults.get("disabled", 0.0)
        self.default_confidence = confidence_defaults.get("default", 0.5)
        self.heuristic_boost = confidence_defaults.get("heuristic_boost", 0.2)

        # Optional ML anomaly signal. It only counts when a trained model was
        # loaded. Constructed only when ml.enabled, so Triage stays cheap.
        self.ml_enabled = bool(global_config.get("ml.enabled", False))
        self._ml_recognizer = None
        if self.ml_enabled:
            try:
                from siorf.core.ml_pattern_recognizer import MLPatternRecognizer
                self._ml_recognizer = MLPatternRecognizer(global_config.get("ml", {}))
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("ML pattern recognizer unavailable, skipping: %s", exc)
                self.ml_enabled = False

    def score(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Return a production-safe triage score using deterministic heuristics.
        """
        if not self.enabled:
            return {"triage_score": self.disabled_score, "source": "disabled"}

        score = float(finding.get("confidence", self.default_confidence))
        severity = str(finding.get("severity", "medium")).lower()
        metrics = finding.get("metrics", {}) or {}
        evidence = finding.get("evidence", {}) or {}

        severity_weights = {
            "critical": 0.35,
            "high": 0.25,
            "medium": 0.1,
            "low": 0.0,
        }
        score += severity_weights.get(severity, 0.05)

        if metrics:
            numeric_metrics = [
                float(value) for value in metrics.values()
                if isinstance(value, (int, float))
            ]
            if numeric_metrics:
                score += min(0.2, sum(numeric_metrics) / len(numeric_metrics) * 0.2)

        if evidence:
            score += min(0.1, len(evidence) * 0.02)

        payload = str(finding.get("payload", "") or "")
        if payload:
            score += min(0.05, len(payload) / 1000.0)

        source = "heuristic"

        ml_anomaly = self._ml_anomaly_signal(finding)
        if ml_anomaly is not None:
            is_anomaly, ml_confidence, _reason = ml_anomaly
            # An anomalous response relative to learned patterns nudges
            # confidence up; a normal-looking response nudges it down slightly.
            score += (self.heuristic_boost * ml_confidence) if is_anomaly else -0.05
            source = f"{source}+ml-model"

        return {"triage_score": round(min(1.0, max(0.0, score)), 3), "source": source}

    async def score_async(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Like score(), but for findings that land in the ambiguous band
        (neither a clean accept nor a clean reject), also consults the
        airgapped local LLM judge as a second opinion before returning.

        Only called for ambiguous cases - a confirmed or rejected finding
        never needs the extra latency of an LLM round-trip.
        """
        result = self.score(finding)
        if not self.llm_enabled:
            return result

        llm_verdict = await self._llm_judge_signal(finding)
        if llm_verdict is None:
            return result

        score = result["triage_score"]
        if llm_verdict["verdict"] == "confirmed":
            score = min(1.0, score + self.heuristic_boost * llm_verdict["confidence"])
        elif llm_verdict["verdict"] == "false_positive":
            score = max(0.0, score - self.heuristic_boost * llm_verdict["confidence"])

        return {
            "triage_score": round(score, 3),
            "source": f"{result['source']}+llm",
            "llm_verdict": llm_verdict["verdict"],
            "llm_reason": llm_verdict["reason"],
        }

    async def _llm_judge_signal(self, finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            from siorf.api.services.local_llm_service import LocalLLMService

            result = await LocalLLMService().judge_finding(finding)
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("LLM judge unavailable, skipping: %s", exc)
            return None
        if not result.get("available"):
            return None
        return result

    async def enrich_with_exploitdb(self, finding: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
        """
        Attach known Exploit-DB entries for a finding's CVE, if one is present
        in its evidence. Purely additive metadata — does not affect
        triage_score or trigger anything automatically.
        """
        evidence = finding.get("evidence", {}) or {}
        cve_id = evidence.get("cve_id") or evidence.get("cve")
        if not cve_id:
            return None
        try:
            from siorf.storage.database_factory import create_database
            from siorf.storage.exploitdb_repository import ExploitDBRepository

            db = create_database()
            await db.connect()
            repo = ExploitDBRepository(db)
            return await repo.search_by_cve(str(cve_id))
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("Exploit-DB enrichment skipped: %s", exc)
            return None

    def _ml_anomaly_signal(self, finding: Dict[str, Any]):
        """
        Return (is_anomaly, confidence, reason) from the trained model, or None
        when ML is disabled or no model has actually been trained.
        """
        if not self.ml_enabled or self._ml_recognizer is None:
            return None
        if not getattr(self._ml_recognizer, "model_trained", False):
            return None
        test_results = finding.get("test_results") or {}
        if not isinstance(test_results, dict) or not test_results:
            return None

        feed_intel = finding.get("feed_intelligence") or {}
        records = feed_intel.get("records") or []
        cvss_score = next(
            (r.get("cvss_score") for r in records if isinstance(r.get("cvss_score"), (int, float))),
            None,
        )
        response = {
            "status_code": test_results.get("status_code", 0),
            "headers": test_results.get("headers", {}) or {},
            "body": test_results.get("body", ""),
            "elapsed_time": test_results.get("elapsed_time", 0.0),
            "is_kev": bool(feed_intel.get("kev")),
            "cvss_score": cvss_score if cvss_score is not None else 0.0,
            "feed_sources": feed_intel.get("sources") or [],
        }
        context = str(finding.get("vulnerability") or finding.get("type") or "")
        try:
            return self._ml_recognizer.predict_vulnerability(response, context=context)
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("ML trained-model prediction failed: %s", exc)
            return None
