"""Safe API attack matrix for BOLA/IDOR, mass assignment, auth, and limits."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Dict, List, Optional, Tuple

from siorf.utils.http_client import HTTPClient
from siorf.detection.access_control_detector import AccessControlDetector
from siorf.discovery.url_identifier_detector import (
    URLIdentifier,
    find_url_identifiers,
    replace_url_identifier,
)
from siorf.discovery.authenticated_dast import build_role_diff_evidence

# Bounded by construction: at most this many id-looking segments/params per
# URL are swept, and at most these two adjacent offsets per identifier - this
# is a small, fixed adjacent-object check, never an open-ended enumeration.
_MAX_IDENTIFIERS_PER_URL = 2
_ID_SWEEP_OFFSETS = (-1, 1)


class APIAttackMatrix:
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.http = HTTPClient(config=self.config.get("http", {}))
        self.access_control_detector = AccessControlDetector(config=self.config.get("access_control", {}))

    async def run(self, endpoints: List[Dict[str, Any]], auth_profiles: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        findings: List[Dict[str, Any]] = []
        for endpoint in endpoints[: int(self.config.get("max_endpoints", 50))]:
            findings.extend(await self._test_endpoint(endpoint, auth_profiles or {}))
        return {
            "findings": findings,
            "statistics": {"tested_endpoints": len(endpoints), "finding_count": len(findings)},
        }

    async def close(self) -> None:
        await self.http.close()

    async def _test_endpoint(self, endpoint: Dict[str, Any], auth_profiles: Dict[str, Any]) -> List[Dict[str, Any]]:
        url = str(endpoint.get("url") or endpoint.get("path") or "")
        method = str(endpoint.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")):
            return []
        findings = []
        primary_headers = self._role_headers(auth_profiles.get("primary"))
        baseline = await self._request(method, url, headers=primary_headers)
        unauth = await self._request(method, url, headers={})
        if method in {"POST", "PUT", "PATCH", "DELETE"} and unauth and unauth.status_code < 400:
            findings.append(self._finding("api_auth_bypass", "State-changing API endpoint responded without authentication", "high", endpoint, unauth, {"baseline_status": baseline.status_code if baseline else None}))

        # Single-session horizontal IDOR check: works with just `primary`,
        # no second role required. See _run_id_sweep for the bounded
        # adjacent-object-id technique and why its comparison polarity is
        # inverted relative to the two-role check below.
        if method == "GET":
            findings.extend(await self._run_id_sweep(endpoint, url, primary_headers, baseline))

        # Two-role vertical BOLA/IDOR check: only runs if a second role was
        # explicitly configured - unchanged from the original behavior for
        # scans that do supply one.
        secondary = auth_profiles.get("secondary")
        if secondary:
            secondary_headers = self._role_headers(secondary)
            alternate = await self._request(method, self._mutate_object_id(url), headers=secondary_headers)
            if alternate and baseline and alternate.status_code == baseline.status_code and alternate.status_code < 400:
                comparison = self.access_control_detector.compare(alternate, baseline)
                low_role_name = self._role_name(secondary, "secondary")
                high_role_name = self._role_name(auth_profiles.get("primary"), "primary")
                findings.append(self._finding(
                    "api_bola_idor",
                    "Possible BOLA/IDOR: alternate role/object returned comparable success",
                    "high",
                    endpoint,
                    alternate,
                    {
                        "baseline_status": baseline.status_code,
                        **build_role_diff_evidence(
                            endpoint=self._mutate_object_id(url),
                            method=method,
                            low_role=low_role_name,
                            high_role=high_role_name,
                            comparison=comparison,
                            low_response=alternate,
                            high_response=baseline,
                        ),
                    },
                ))

        if method in {"POST", "PUT", "PATCH"}:
            mass = await self._request(method, url, headers=primary_headers, json_body={"__siorf_probe": True, "is_admin": True, "role": "admin"})
            if mass and mass.status_code < 400:
                findings.append(self._finding("api_mass_assignment_probe", "Mass-assignment probe accepted a privileged-looking field set", "medium", endpoint, mass, {}))

        if self.config.get("test_rate_limits", False):
            statuses = []
            for _ in range(min(10, int(self.config.get("rate_limit_probe_count", 5)))):
                response = await self._request("GET", url, headers=primary_headers)
                if response:
                    statuses.append(response.status_code)
                await asyncio.sleep(float(self.config.get("rate_limit_delay", 0.05)))
            if len(statuses) >= 5 and all(status < 400 for status in statuses):
                findings.append({
                    "vulnerability": "api_rate_limit_missing",
                    "endpoint": url,
                    "parameter": "",
                    "payload": "bounded repeated safe requests",
                    "confidence": 0.55,
                    "severity": "medium",
                    "method": "GET",
                    "evidence": {"statuses": statuses, "confidence_reason": "Bounded repeated requests did not trigger throttling."},
                })
        return findings

    def _sweep_candidate_urls(self, url: str) -> List[Tuple[str, URLIdentifier, str]]:
        """Return a small, bounded set of adjacent-object-id variants of
        `url`. Numeric IDs only: a UUID has no meaningful "adjacent" value
        to guess, so UUID identifiers are detected/reported for future
        two-role comparison but are never swept here - sweeping would just
        be guessing a random UUID, not a meaningful adjacent-object probe."""
        identifiers = find_url_identifiers(url)[:_MAX_IDENTIFIERS_PER_URL]
        candidates: List[Tuple[str, URLIdentifier, str]] = []
        for identifier in identifiers:
            if identifier.kind != "numeric":
                continue
            base_value = int(identifier.value)
            for offset in _ID_SWEEP_OFFSETS:
                new_value = base_value + offset
                if new_value < 0:
                    continue
                mutated = replace_url_identifier(url, identifier, str(new_value))
                description = f"{identifier.location}:{identifier.param_name or identifier.segment_index} {identifier.value}->{new_value}"
                candidates.append((mutated, identifier, description))
        max_requests = int(self.config.get("id_sweep_max_requests", 4))
        return candidates[:max_requests]

    async def _run_id_sweep(self, endpoint: Dict[str, Any], url: str, primary_headers: Dict[str, str], baseline) -> List[Dict[str, Any]]:
        """Bounded single-session horizontal IDOR check: with only the
        session that's already logged in, replay the SAME authenticated
        request against a couple of adjacent object IDs discovered in the
        URL. If an adjacent ID also succeeds and returns materially
        different (not just a generic error/empty page rendered with a 200)
        content, the session can read an object it never referenced -
        exactly the horizontal-IDOR signal, without needing a second role.

        Note on polarity: AccessControlDetector.compare()'s `is_issue` flag
        means "too similar" for its original two-role use (a low-priv
        response that looks like the high-priv one is suspicious there).
        Here the interesting case is the OPPOSITE direction - "distinctly
        different, but still a successful response" - so this deliberately
        reads `diff_score`/status directly instead of `is_issue`.
        """
        if not baseline or baseline.status_code >= 400:
            return []
        findings: List[Dict[str, Any]] = []
        min_diff = float(self.config.get("id_sweep_min_diff", 0.05))
        for mutated_url, identifier, description in self._sweep_candidate_urls(url):
            adjacent = await self._request("GET", mutated_url, headers=primary_headers)
            if not adjacent or adjacent.status_code >= 400:
                continue  # adjacent object not accessible with this session - expected, not a finding
            comparison = self.access_control_detector.compare(baseline, adjacent)
            if comparison.diff_score >= min_diff:
                findings.append(self._finding(
                    "api_idor_id_sweep",
                    "Same session accessed an adjacent object ID with a distinct, successful response",
                    "high",
                    endpoint, adjacent,
                    {
                        "swept_from": url,
                        "swept_to": mutated_url,
                        "mutation": description,
                        "baseline_status": baseline.status_code,
                        "diff_score": comparison.diff_score,
                        "bounded_offsets_tried": list(_ID_SWEEP_OFFSETS),
                        "confidence_tier": "behavioral",
                    },
                ))
        return findings

    async def _request(self, method: str, url: str, headers: Dict[str, str], json_body: Optional[Dict[str, Any]] = None):
        try:
            if method == "POST":
                return await self.http.post(url, json=json_body, headers=headers)
            if method == "PUT":
                return await self.http.put(url, json=json_body, headers=headers)
            if method == "PATCH":
                return await self.http.patch(url, json=json_body, headers=headers)
            if method == "DELETE":
                return await self.http.delete(url, json=json_body, headers=headers)
            return await self.http.get(url, headers=headers)
        except Exception:
            return None

    def _role_headers(self, role: Any) -> Dict[str, str]:
        """Accept an AuthRole (siorf/discovery/auth_handler.py, .headers/.cookies),
        a plain headers dict, or a legacy bearer-token string. AuthRole is
        the shape every other consumer (discovery, attack engines) already
        uses for an authenticated session - accepting it directly here
        (instead of forcing it down into a bearer string) is the actual fix
        for why this module never received a working cookie-based session."""
        if role is None:
            return {}
        if isinstance(role, str):
            return {"Authorization": role} if role else {}
        if isinstance(role, dict) and ("headers" in role or "cookies" in role):
            headers = dict(role.get("headers") or {})
            cookies = dict(role.get("cookies") or {})
            if cookies:
                headers.setdefault("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
            return headers
        if isinstance(role, dict):
            return dict(role)  # plain headers dict, no headers/cookies sub-keys
        headers = dict(getattr(role, "headers", None) or {})
        cookies = dict(getattr(role, "cookies", None) or {})
        if cookies:
            headers.setdefault("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
        return headers

    def _role_name(self, role: Any, fallback: str) -> str:
        if isinstance(role, dict):
            return str(role.get("name") or role.get("role") or fallback)
        return str(getattr(role, "name", None) or fallback)

    def _mutate_object_id(self, url: str) -> str:
        return url.replace("/1", "/2").replace("=1", "=2")

    def _finding(self, vuln: str, title: str, severity: str, endpoint: Dict[str, Any], response: Any, extra: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "vulnerability": vuln,
            "endpoint": endpoint.get("url") or endpoint.get("path"),
            "parameter": "",
            "payload": title,
            "confidence": 0.65,
            "severity": severity,
            "method": endpoint.get("method", "GET"),
            "evidence": {
                "status_code": response.status_code,
                "response_headers": response.headers,
                "body_sample": response.body[:1000].decode("utf-8", errors="ignore") if response.body else "",
                "elapsed_time": response.elapsed_time,
                "tested_at": time.time(),
                "confidence_reason": title,
                **extra,
            },
        }
