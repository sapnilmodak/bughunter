"""Authenticated, role-aware attack orchestration helpers."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .api_attack_matrix import APIAttackMatrix
from .oob_collaborator import AirgappedCollaborator
from .proof_schema import normalize_finding


class AuthenticatedAttackOrchestrator:
    """Runs safe role-aware attack passes across already discovered endpoints."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.collaborator = AirgappedCollaborator(self.config.get("oob_storage_path"))

    async def run_post_detection(
        self,
        *,
        scan_id: str,
        target: str,
        discovery_results: Dict[str, Any],
        findings: List[Dict[str, Any]],
        auth_role: Optional[Any] = None,
        secondary_role: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        auth_role/secondary_role: real AuthRole objects (siorf/discovery/auth_handler.py)
        for the API attack matrix's single-session and (optional) two-role
        checks. Falls back to self.config["auth_profiles"] (legacy flat dict)
        when neither is passed, so existing callers that only set config
        keep working unchanged.
        """
        normalized = [normalize_finding(f) for f in findings if isinstance(f, dict)]
        chained = self._build_chains(normalized)
        canaries = self._build_oob_canaries(scan_id, target, normalized)
        for canary in canaries:
            observations = self.collaborator.observations_for(canary["token"])
            canary["observations"] = observations
            canary["oob_confirmed"] = bool(observations)
        api_findings = await self._run_api_matrix(discovery_results, auth_role, secondary_role)
        return {
            "findings": normalized + [normalize_finding(f) for f in api_findings],
            "attack_chains": chained,
            "oob_canaries": canaries,
            "stats": {
                "normalized_findings": len(normalized),
                "api_matrix_findings": len(api_findings),
                "attack_chains": len(chained),
                "oob_canaries": len(canaries),
                "oob_confirmed": sum(1 for c in canaries if c.get("oob_confirmed")),
            },
        }

    async def _run_api_matrix(
        self,
        discovery_results: Dict[str, Any],
        auth_role: Optional[Any] = None,
        secondary_role: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        endpoints = []
        for item in discovery_results.get("endpoint_details") or discovery_results.get("endpoints_detail") or []:
            if isinstance(item, dict):
                endpoints.append(item)
        for url in discovery_results.get("urls") or []:
            if isinstance(url, str):
                endpoints.append({"url": url, "method": "GET"})
        if not endpoints:
            return []

        auth_profiles: Dict[str, Any] = dict(self.config.get("auth_profiles") or {})
        if auth_role is not None:
            auth_profiles["primary"] = auth_role
        if secondary_role is not None:
            auth_profiles["secondary"] = secondary_role

        matrix = APIAttackMatrix(config=self.config.get("api_attack_matrix", {}))
        try:
            result = await matrix.run(endpoints, auth_profiles=auth_profiles)
            return result.get("findings", [])
        finally:
            await matrix.close()

    def _build_oob_canaries(self, scan_id: str, target: str, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        families = {str(f.get("vulnerability") or f.get("vuln_type") or "").lower() for f in findings}
        wanted = []
        if any("ssrf" in f for f in families):
            wanted.append("ssrf")
        if any("xss" in f for f in families):
            wanted.append("xss")
        if any("xxe" in f for f in families):
            wanted.append("xxe")
        return [self.collaborator.create_canary(scan_id, family, target) for family in wanted]

    def _build_chains(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        by_family: Dict[str, List[Dict[str, Any]]] = {}
        for finding in findings:
            family = str(finding.get("vulnerability") or finding.get("vuln_type") or "").lower()
            by_family.setdefault(family, []).append(finding)
        chains = []
        if any("xss" in f for f in by_family):
            chains.append(self._chain("xss-session-impact", ["xss", "session-cookie-review", "account-action-replay"], by_family))
        if any("ssrf" in f for f in by_family):
            chains.append(self._chain("ssrf-internal-discovery", ["ssrf", "metadata-denylist", "egress-policy-review"], by_family))
        if any("sqli" in f or "sql" in f for f in by_family):
            chains.append(self._chain("sqli-auth-impact", ["sqli", "database-error-proof", "auth-boundary-review"], by_family))
        if any("idor" in f or "access" in f for f in by_family):
            chains.append(self._chain("idor-role-impact", ["object-reference", "secondary-role-replay", "authorization-fix"], by_family))
        return chains

    def _chain(self, name: str, stages: List[str], by_family: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
        evidence = []
        blob = json.dumps(by_family, default=str).lower()
        for stage in stages:
            evidence.append({"stage": stage, "supported": stage.split("-")[0] in blob or stage in blob})
        return {
            "name": name,
            "stages": evidence,
            "auto_execute": False,
            "airgapped": True,
            "next_action": "Run only safe verification steps and require manual approval for any intrusive proof.",
        }
