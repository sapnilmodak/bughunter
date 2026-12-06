"""
Finding validation — evidence scoring + HTTP replay using stored request metadata when present.
"""

from __future__ import annotations

import json
from copy import deepcopy
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_ID_KEYS = frozenset({"id", "user_id", "userId", "uid", "account_id", "accountId", "order_id"})


def _headers_from_finding(finding: Dict[str, Any]) -> Dict[str, str]:
    req = finding.get("request")
    if not isinstance(req, dict):
        return {}
    raw = req.get("headers")
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items() if v is not None}
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return {str(k): str(v) for k, v in parsed.items()}
        except json.JSONDecodeError:
            pass
    return {}


def _parse_json_body_from_finding(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    req = finding.get("request")
    if not isinstance(req, dict):
        return None
    for key in ("json", "body", "json_body"):
        b = req.get(key)
        if b is None:
            continue
        if isinstance(b, dict):
            return deepcopy(b)
        if isinstance(b, str):
            try:
                o = json.loads(b)
                return deepcopy(o) if isinstance(o, dict) else None
            except json.JSONDecodeError:
                return None
    return None


# A target authorizer answers "may this engagement issue live traffic at this
# URL right now?". Every API-exposed caller supplies one bound to the
# authorized_targets allow-list, so an out-of-scope / internal / metadata host is
# never contacted (SSRF + engagement-scope backstop that lives in the engine, not
# just at the route). It is kept as an injected callback so the engine needs no
# DB handle and no dependency on any one authorization implementation.
TargetAuthorizer = Callable[[str], Awaitable[bool]]


async def validate_finding(
    finding: Dict[str, Any],
    authorizer: Optional[TargetAuthorizer] = None,
) -> Dict[str, Any]:
    reasons: List[str] = []
    conf = finding.get("confidence")
    if isinstance(conf, (int, float)) and conf >= 0.85:
        reasons.append("high_confidence_score")
    tr = finding.get("test_results") or {}
    if isinstance(tr, dict) and tr.get("status_code"):
        reasons.append("has_test_result_status")

    endpoint = str(finding.get("endpoint") or "")
    method = str(finding.get("method") or "GET").upper()
    headers = _headers_from_finding(finding)
    json_body = _parse_json_body_from_finding(finding)

    replay: Dict[str, Any] = {"attempted": False, "method": method}
    mutation_replay: Optional[Dict[str, Any]] = None

    # Engagement-scope / SSRF backstop: only replay against a host this
    # engagement is authorized to touch. Every API-exposed caller injects an
    # authorizer bound to the authorized_targets allow-list, so an out-of-scope,
    # internal or metadata host is never contacted; the finding is still scored
    # on its non-network signals. A None authorizer keeps the legacy in-process
    # behavior for callers that have already constrained the target (logged so it
    # stays auditable). The replay only ever targets the finding's own stored
    # endpoint, so an authorized finding cannot be bounced at another host.
    is_http = endpoint.startswith("http")
    live_allowed = is_http
    if is_http and authorizer is not None:
        try:
            live_allowed = bool(await authorizer(endpoint))
        except Exception as exc:  # noqa: BLE001 - any authorizer failure denies
            logger.warning("Finding-validation target authorizer errored for %s: %s", endpoint, exc)
            live_allowed = False
        if not live_allowed:
            replay = {"attempted": False, "method": method, "skipped": "target_not_authorized"}
    elif is_http:
        logger.warning(
            "Finding validation replaying %s without a target authorizer (legacy caller)", endpoint
        )

    if live_allowed:
        try:
            client = HTTPClient(config={"timeout": 12, "max_retries": 0})
            if method == "GET":
                resp = await client.get(endpoint, headers=headers or None)
                replay = {
                    "attempted": True,
                    "method": "GET",
                    "status_code": resp.status_code,
                    "reachable": resp.status_code < 600,
                    "used_stored_headers": bool(headers),
                }
                if 200 <= resp.status_code < 500:
                    reasons.append("endpoint_reachable")
            elif method == "POST" and json_body is not None:
                resp = await client.post(endpoint, json=json_body, headers=headers or None)
                replay = {
                    "attempted": True,
                    "method": "POST",
                    "status_code": resp.status_code,
                    "reachable": resp.status_code < 600,
                    "used_stored_headers": bool(headers),
                    "used_stored_json_body": True,
                }
                if 200 <= resp.status_code < 500:
                    reasons.append("endpoint_reachable_post_json")
                mutated, mresp = await _try_id_mutation_post(client, endpoint, json_body, headers)
                if mutated is not None:
                    mutation_replay = {
                        "mutated_body_key": mutated,
                        "status_code": mresp.status_code if mresp else None,
                        "length": len(mresp.body or b"") if mresp else 0,
                    }
                    if mresp and len(mresp.body or b"") != len(resp.body or b""):
                        reasons.append("post_id_mutation_different_response_size")
            elif method == "POST":
                resp = await client.post(endpoint, json={}, headers=headers or None)
                replay = {
                    "attempted": True,
                    "method": "POST",
                    "status_code": resp.status_code,
                    "note": "empty_json_body",
                    "used_stored_headers": bool(headers),
                }
        except Exception as exc:  # noqa: BLE001
            replay = {"attempted": True, "error": str(exc), "method": method}
            logger.debug("Validation replay failed: %s", exc)

    if mutation_replay:
        replay["mutation"] = mutation_replay

    # Require at least two independent corroborating signals before treating a
    # finding as VERIFIED — a single weak signal (e.g. confidence score alone,
    # or the endpoint merely being reachable) is not proof of exploitability.
    signal_count = len(reasons)
    if signal_count >= 2:
        status = "VERIFIED"
    elif signal_count == 1:
        status = "LIKELY"
    else:
        status = "NOT_VERIFIED"
        reasons.append("insufficient_automated_evidence")

    return {
        "status": status,
        "reasons": reasons,
        "replay": replay,
        "exploitable_hint": str(finding.get("vulnerability") or finding.get("type") or ""),
    }


async def _try_id_mutation_post(
    client: HTTPClient,
    url: str,
    json_body: Dict[str, Any],
    headers: Optional[Dict[str, str]],
) -> Tuple[Optional[str], Any]:
    """If body contains an integer id-like key, POST n+1 and return (key, response)."""
    for key in _ID_KEYS:
        if key not in json_body:
            continue
        val = json_body[key]
        if isinstance(val, bool):
            continue
        if isinstance(val, int):
            mutated = deepcopy(json_body)
            mutated[key] = val + 1
            try:
                r2 = await client.post(url, json=mutated, headers=headers or None)
                return key, r2
            except Exception:  # noqa: BLE001
                return key, None
        if isinstance(val, str) and val.isdigit():
            mutated = deepcopy(json_body)
            mutated[key] = str(int(val, 10) + 1)
            try:
                r2 = await client.post(url, json=mutated, headers=headers or None)
                return key, r2
            except Exception:  # noqa: BLE001
                return key, None
    return None, None


async def validate_scan_findings(
    findings: List[Dict[str, Any]],
    authorizer: Optional[TargetAuthorizer] = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for idx, f in enumerate(findings):
        row = await validate_finding(f, authorizer=authorizer)
        row["finding_index"] = idx
        out.append(row)
    return out
