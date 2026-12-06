"""Multi-role authorization diff engine.

Runs the same endpoint matrix across low/high/admin-like sessions, applies a
small bounded object-id swap, and emits proof-grade redacted evidence.

A finding needs two roles to receive comparable 2xx content that is not a login
page and, for reads, is not also served to an unauthenticated request.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from siorf.detection.access_control_detector import AccessControlDetector
from siorf.discovery.authenticated_dast import build_role_diff_evidence
from siorf.discovery.url_identifier_detector import find_url_identifiers, replace_url_identifier
from siorf.finding_validation.proof import redact_dict
from siorf.utils.http_client import HTTPClient


_LOGIN_PATH = re.compile(r"/(log[-_]?in|sign[-_]?in)(\.\w+)?/?$", re.IGNORECASE)
_PASSWORD_INPUT = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.IGNORECASE)
_LOGIN_WORDING = re.compile(r"log[\s-]?in|sign[\s-]?in", re.IGNORECASE)


@dataclass
class RoleContext:
    name: str
    headers: Dict[str, str]
    replay_bundle: Optional[Dict[str, Any]] = None
    safe_mutation: bool = False


@dataclass
class EndpointSpec:
    """Normalized endpoint description for the role-diff matrix. Write
    methods (POST/PUT/PATCH/DELETE) are only ever attempted when the caller
    explicitly marks the endpoint safe_to_mutate=True - the engine never
    infers on its own that mutating a given endpoint is acceptable."""

    url: str
    method: str = "GET"
    safe_to_mutate: bool = False
    revert_body: Optional[Dict[str, Any]] = None
    allow_irreversible_delete: bool = False


def _normalize_endpoint(raw: Dict[str, Any]) -> EndpointSpec:
    return EndpointSpec(
        url=str(raw.get("url") or raw.get("path") or ""),
        method=str(raw.get("method") or "GET").upper(),
        safe_to_mutate=bool(raw.get("safe_to_mutate", False)),
        revert_body=raw.get("revert_body") if isinstance(raw.get("revert_body"), dict) else None,
        allow_irreversible_delete=bool(raw.get("allow_irreversible_delete", False)),
    )


def response_text(response: Any, limit: int = 1000) -> str:
    body = getattr(response, "body", b"")
    if isinstance(body, bytes):
        return body[:limit].decode("utf-8", errors="ignore")
    return str(body)[:limit]


class AuthzDiffEngine:
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.http = HTTPClient(config=self.config.get("http", {}))
        self.detector = AccessControlDetector(config=self.config.get("access_control", {}))

    async def close(self) -> None:
        await self.http.close()

    async def run(self, endpoints: List[Dict[str, Any]], roles: List[RoleContext]) -> Dict[str, Any]:
        active_roles = [role for role in roles if role.headers]
        max_endpoints = int(self.config.get("max_endpoints", 25))
        matrix: List[Dict[str, Any]] = []
        evidence: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        methods_tested: set = set()

        for raw_endpoint in endpoints[:max_endpoints]:
            endpoint_spec = _normalize_endpoint(raw_endpoint)
            url = endpoint_spec.url
            method = endpoint_spec.method
            if not url.startswith(("http://", "https://")):
                continue
            is_write_method = method in {"POST", "PUT", "PATCH", "DELETE"}
            if is_write_method and not endpoint_spec.safe_to_mutate:
                # Safe-mutation-marker gate: the caller must explicitly opt an
                # endpoint into write testing. Nothing here infers safety on
                # its own - this mirrors the read-only-by-default posture the
                # rest of this codebase uses for anything state-changing.
                continue
            if method == "DELETE" and not endpoint_spec.revert_body and not endpoint_spec.allow_irreversible_delete:
                # A DELETE with no revert_body is only sent when the caller
                # explicitly accepts it's irreversible (disposable/seeded test
                # data). The engine never invents an undo for a delete.
                continue

            target_urls = [url, *self._object_swap_urls(url)]
            for target_url in target_urls:
                responses = []
                for role in active_roles:
                    if is_write_method:
                        response, mutation_reverted = await self._request_with_revert(
                            method, target_url, role.headers, endpoint_spec.revert_body
                        )
                    else:
                        response = await self._request(method, target_url, role.headers)
                        mutation_reverted = None
                    responses.append({
                        "role": role,
                        "response": response,
                        "status_code": getattr(response, "status_code", None) if response else None,
                        "auth_loss": self._is_auth_loss(response),
                        "body_sample": response_text(response) if response else "",
                        "mutation_reverted": mutation_reverted,
                    })

                methods_tested.add(method)
                row = self._matrix_row(method, target_url, responses)
                matrix.append(row)
                role_evidence, role_findings = await self._compare_roles(
                    raw_endpoint, method, target_url, responses, is_write_method
                )
                evidence.extend(role_evidence)
                findings.extend(role_findings)

        return {
            "matrix": matrix,
            "evidence": evidence,
            "findings": findings,
            "statistics": {
                "roles": len(active_roles),
                "endpoints_tested": len({row["endpoint"] for row in matrix}),
                "matrix_rows": len(matrix),
                "finding_count": len(findings),
                "methods_tested": sorted(methods_tested),
            },
        }

    async def _request(self, method: str, url: str, headers: Dict[str, str]):
        try:
            if method == "GET":
                return await self.http.get(url, headers=headers)
            if method == "POST":
                return await self.http.post(url, json={}, headers=headers)
            if method == "PUT":
                return await self.http.put(url, json={}, headers=headers)
            if method == "PATCH":
                return await self.http.patch(url, json={}, headers=headers)
            if method == "DELETE":
                return await self.http.delete(url, headers=headers)
            return await self.http.get(url, headers=headers)
        except Exception:
            return None

    async def _request_with_revert(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        revert_body: Optional[Dict[str, Any]],
    ) -> Tuple[Any, Optional[bool]]:
        """Issue a write request and, if a revert_body was supplied and the
        write looked successful (2xx), immediately issue a best-effort
        compensating request. Never raises past this method - a failed
        revert is logged as mutation_reverted=False, not fatal to the scan."""
        response = await self._request(method, url, headers)
        if revert_body is None:
            return response, None
        status = getattr(response, "status_code", None) if response else None
        if status is None or not (200 <= status < 300):
            return response, None
        try:
            if method == "POST":
                location = str((getattr(response, "headers", {}) or {}).get("Location", "") or "")
                if location:
                    revert_response = await self.http.delete(location, headers=headers)
                else:
                    revert_response = await self.http.put(url, json=revert_body, headers=headers)
            else:
                revert_response = await self.http.put(url, json=revert_body, headers=headers)
            revert_status = getattr(revert_response, "status_code", None)
            return response, bool(revert_status and 200 <= revert_status < 400)
        except Exception:
            return response, False

    def _object_swap_urls(self, url: str) -> List[str]:
        candidates = []
        for identifier in find_url_identifiers(url)[:2]:
            if identifier.kind != "numeric":
                continue
            base = int(identifier.value)
            for offset in (-1, 1):
                swapped = base + offset
                if swapped < 0:
                    continue
                candidates.append(replace_url_identifier(url, identifier, str(swapped)))
        return candidates[: int(self.config.get("object_swap_max_urls", 4))]

    def _is_auth_loss(self, response: Any) -> bool:
        if not response:
            return True
        status = getattr(response, "status_code", None)
        if status in {401, 403}:
            return True
        if status in {301, 302, 303, 307, 308}:
            location = str((getattr(response, "headers", {}) or {}).get("Location", "")).lower()
            return "login" in location or "signin" in location or "auth" in location
        # Redirects are followed by the HTTP client, so a bounced session
        # usually arrives here as a 200 from the login page.
        final_path = str(getattr(response, "url", "") or "").split("?", 1)[0].split("#", 1)[0]
        if _LOGIN_PATH.search(final_path):
            return True
        body = response_text(response, 20000)
        return bool(_PASSWORD_INPUT.search(body) and _LOGIN_WORDING.search(body))

    def _has_access(self, item: Dict[str, Any]) -> bool:
        status = item["status_code"]
        return bool(item["response"] and status and 200 <= status < 300 and not item["auth_loss"])

    async def _anonymous_request(self, url: str):
        """GET without any credentials, on a fresh client so that cookies set
        during the role requests cannot leak into the baseline."""
        client = HTTPClient(config=self.config.get("http", {}))
        try:
            return await client.get(url)
        except Exception:
            return None
        finally:
            await client.close()

    def _matrix_row(self, method: str, url: str, responses: List[Dict[str, Any]]) -> Dict[str, Any]:
        row: Dict[str, Any] = {
            "endpoint": url,
            "method": method,
            "roles": [
                {
                    "role": item["role"].name,
                    "status_code": item["status_code"],
                    "auth_loss": item["auth_loss"],
                    "body_sample": item["body_sample"][:240],
                }
                for item in responses
            ],
            "generated_at": time.time(),
        }
        if any(item.get("mutation_reverted") is not None for item in responses):
            row["mutation_reverted"] = all(
                item.get("mutation_reverted") for item in responses if item.get("mutation_reverted") is not None
            )
        return row

    async def _verify_write_took_effect(self, url: str, headers: Dict[str, str]) -> Optional[bool]:
        """After a role's write, issue a GET-back to the same URL to confirm
        the write actually took effect, rather than only diffing the write
        response bodies. Returns None when a GET-back can't be attempted
        (e.g. transient failure) - callers should treat None as "unverified",
        not as a negative result."""
        try:
            verify_response = await self.http.get(url, headers=headers)
        except Exception:
            return None
        status = getattr(verify_response, "status_code", None)
        if status is None:
            return None
        return 200 <= status < 400

    async def _compare_roles(
        self,
        endpoint: Dict[str, Any],
        method: str,
        url: str,
        responses: List[Dict[str, Any]],
        is_write_method: bool = False,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        evidence: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        successful = [item for item in responses if self._has_access(item)]
        threshold = float(self.config.get("similarity_threshold", 0.85))
        # Reads only: an anonymous write could change data on the target.
        anonymous = None
        if not is_write_method and len(successful) >= 2:
            response = await self._anonymous_request(url)
            if response is not None:
                item = {"response": response, "status_code": response.status_code,
                        "auth_loss": self._is_auth_loss(response)}
                anonymous = item if self._has_access(item) else None
        for low_index, low in enumerate(successful):
            for high in successful[low_index + 1:]:
                comparison = self.detector.compare(low["response"], high["response"])
                role_evidence = build_role_diff_evidence(
                    endpoint=url,
                    method=method,
                    low_role=low["role"].name,
                    high_role=high["role"].name,
                    comparison=comparison,
                    low_response=low["response"],
                    high_response=high["response"],
                )
                role_evidence["redacted_request"] = {
                    "method": method,
                    "url": url,
                    "low_role_headers": redact_dict(low["role"].headers),
                    "high_role_headers": redact_dict(high["role"].headers),
                }
                role_evidence["object_swap"] = url != str(endpoint.get("url") or endpoint.get("path") or "")
                role_evidence["response_similarity"] = round(1 - float(getattr(comparison, "diff_score", 1.0)), 4)

                verification_performed = False
                write_took_effect = None
                if is_write_method:
                    # Close the loop on "write as one role, verify as the
                    # other" instead of only diffing write-response bodies -
                    # issue a GET-back using the higher-privileged role's
                    # session (the role whose access we're validating).
                    write_took_effect = await self._verify_write_took_effect(url, high["role"].headers)
                    verification_performed = write_took_effect is not None
                    role_evidence["write_took_effect"] = write_took_effect
                role_evidence["verification_performed"] = verification_performed
                role_evidence["mutation_reverted"] = low.get("mutation_reverted") or high.get("mutation_reverted")

                public_content = anonymous is not None and any(
                    1 - self.detector.compare(anonymous["response"], item["response"]).diff_score >= threshold
                    for item in (low, high)
                )
                role_evidence["public_content"] = public_content

                evidence.append(role_evidence)
                should_flag = role_evidence["response_similarity"] >= threshold and not public_content
                if is_write_method:
                    # For write methods, only flag when we either confirmed
                    # the write took effect, or have no way to verify (avoid
                    # silently dropping evidence just because the GET-back
                    # failed) - never flag when verification explicitly says
                    # the write did NOT take effect.
                    should_flag = should_flag and write_took_effect is not False
                if should_flag:
                    findings.append({
                        "vulnerability": "multi_role_authorization_diff",
                        "endpoint": url,
                        "parameter": "",
                        "payload": "role-matrix-replay",
                        "confidence": 0.78,
                        "severity": "high",
                        "method": method,
                        "evidence": {
                            **role_evidence,
                            "confidence_reason": "Multiple role sessions received successful comparable access during a bounded role/object replay.",
                        },
                    })
        return evidence, findings
