"""Evidence-grounded AI planner for safe attack/testing next steps."""

from __future__ import annotations

from typing import Any, Dict, List


class AIEvidencePlanner:
    """Builds deterministic, source-linked plans; it does not execute tests."""

    def plan(self, target: str, findings: List[Dict[str, Any]], attack_chains: List[Dict[str, Any]]) -> Dict[str, Any]:
        steps = []
        for finding in findings[:100]:
            if not isinstance(finding, dict):
                continue
            evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
            proof = evidence.get("attack_proof") if isinstance(evidence.get("attack_proof"), dict) else {}
            family = finding.get("vulnerability") or finding.get("vuln_type") or "unknown"
            steps.append({
                "finding_id": finding.get("id") or proof.get("proof_id"),
                "family": family,
                "severity": finding.get("severity"),
                "evidence_sources": self._sources(finding, proof),
                "recommended_next_step": self._next_step(str(family).lower()),
                "execution_policy": "manual-gated",
                "auto_execute": False,
                "hallucination_guard": "Only use attached request/response, feed intel, ExploitDB metadata, and local scan evidence.",
            })
        return {
            "target": target,
            "mode": "airgapped-evidence-planner",
            "auto_execute": False,
            "steps": steps,
            "attack_chains": attack_chains,
            "audit": {
                "source_count": sum(len(step["evidence_sources"]) for step in steps),
                "planner": "deterministic-local",
            },
        }

    def _sources(self, finding: Dict[str, Any], proof: Dict[str, Any]) -> List[Dict[str, Any]]:
        sources = []
        if proof:
            sources.append({"type": "attack_proof", "id": proof.get("proof_id"), "schema": proof.get("schema_version")})
        if finding.get("exploitdb_matches"):
            sources.append({"type": "exploitdb", "count": len(finding.get("exploitdb_matches") or [])})
        if finding.get("feed_intelligence"):
            sources.append({"type": "feed_intelligence", "matched_ids": finding.get("feed_intelligence", {}).get("matched_ids", [])})
        if finding.get("exploit_intelligence"):
            sources.append({"type": "exploit_intelligence", "mode": finding.get("exploit_intelligence", {}).get("mode")})
        return sources

    def _next_step(self, family: str) -> str:
        if "xss" in family:
            return "Validate browser context and stored/reflected behavior with non-destructive marker payloads."
        if "ssrf" in family:
            return "Use local OOB canary or safe callback logs to confirm server-side fetch behavior."
        if "sqli" in family or "sql" in family:
            return "Compare baseline/error/timing evidence and confirm parameterized query remediation."
        if "idor" in family or "access" in family:
            return "Replay with authorized secondary role and compare object ownership boundaries."
        if "csrf" in family:
            return "Replay captured state-changing request with/without CSRF token and SameSite context."
        return "Review normalized proof, then run the safest matching verification check."
