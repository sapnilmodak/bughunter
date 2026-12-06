"""Retry-then-reclassify orchestration for findings whose evidence shows
WAF/rate-limit interference.

Kept separate from proof.py (which stays pure/stateless, no I/O) since this
module performs a live HTTP retry and calls the async engine.validate_finding()
replay. Explicit opt-in action (POST /findings/{scan_id}/{finding_index}/reclassify),
not run automatically on every read.
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any, Dict, List, Optional, Tuple

from siorf.detection.waf_fingerprinter import WAFFingerprinter
from siorf.finding_validation.engine import validate_finding
from siorf.finding_validation.proof import build_proof
from siorf.utils.http_client import HTTPClient, HTTPResponse
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def _stored_probe_responses(finding: Dict[str, Any]) -> Tuple[Optional[HTTPResponse], List[HTTPResponse]]:
    """Reconstruct baseline/probe HTTPResponse objects from evidence captured
    at scan time, if present. Returns (None, []) when nothing was stored -
    callers should treat that as "no retry signal available"."""
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    replay_probes = evidence.get("replay_probes")
    if not isinstance(replay_probes, dict):
        return None, []

    def _to_response(raw: Any) -> Optional[HTTPResponse]:
        if not isinstance(raw, dict):
            return None
        body = raw.get("body")
        if isinstance(body, str):
            body = body.encode("utf-8", errors="ignore")
        return HTTPResponse(
            status_code=raw.get("status_code", 0),
            headers=raw.get("headers") or {},
            body=body or b"",
            url=raw.get("url", ""),
            elapsed_time=raw.get("elapsed_time", 0.0),
        )

    baseline = _to_response(replay_probes.get("baseline"))
    probes = [r for r in (_to_response(p) for p in replay_probes.get("probes") or []) if r is not None]
    return baseline, probes


async def reclassify_with_retry(
    finding: Dict[str, Any],
    *,
    scan_id: Optional[str] = None,
    index: Optional[int] = None,
    http_client: Optional[HTTPClient] = None,
    max_retry_attempts: int = 2,
    authorizer: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    If stored evidence shows WAF/rate-limit interference, retry the probe
    with backoff (matching HTTPClient._get_retry_delay's 2**attempt formula)
    before finalizing proof.status. Always re-runs validate_finding() to
    refresh the automated_validation signal. Returns the finding with
    `proof` and `automated_validation` rebuilt.
    """
    next_finding = copy.deepcopy(finding)
    fingerprinter = WAFFingerprinter()

    baseline, probes = _stored_probe_responses(next_finding)
    waf_result = fingerprinter.fingerprint(baseline, [("stored", p) for p in probes]) if (baseline or probes) else None
    rate_limited = fingerprinter.is_rate_limited(probes) if probes else False

    endpoint = str(next_finding.get("endpoint") or "")
    # Fail-closed scope/SSRF backstop: only replay against an authorized target.
    # authorizer=None keeps the legacy in-process behavior for non-route callers.
    retry_allowed = endpoint.startswith("http")
    if retry_allowed and authorizer is not None:
        try:
            retry_allowed = bool(await authorizer(endpoint))
        except Exception as exc:  # noqa: BLE001 - any authorizer failure denies
            logger.warning("Reclassify target authorizer errored for %s: %s", endpoint, exc)
            retry_allowed = False
    if (waf_result and (waf_result.get("blocked_probe_count") or 0) > 0 or rate_limited) and retry_allowed:
        client = http_client or HTTPClient(config={"timeout": 12, "max_retries": 0})
        for attempt in range(max_retry_attempts):
            await asyncio.sleep(min(2 ** attempt, 10.0))
            try:
                retry_response = await client.get(endpoint)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Reclassify retry request failed: %s", exc)
                continue
            if retry_response.status_code not in WAFFingerprinter.BLOCK_STATUS_CODES:
                break

    automated_validation = await validate_finding(next_finding, authorizer=authorizer)
    next_finding["automated_validation"] = automated_validation

    evidence = next_finding.get("evidence") if isinstance(next_finding.get("evidence"), dict) else {}
    waf_signal = {
        "waf_detected": bool(waf_result and waf_result.get("waf_vendor")),
        "waf_vendor": waf_result.get("waf_vendor") if waf_result else None,
        "rate_limited": rate_limited,
        "blocked_probe_count": (waf_result or {}).get("blocked_probe_count", 0),
    } if waf_result is not None else None
    if waf_signal is not None:
        evidence = dict(evidence)
        evidence["waf_fingerprint"] = waf_result
        evidence["rate_limited"] = rate_limited
        next_finding["evidence"] = evidence

    next_finding["proof"] = build_proof(
        next_finding,
        scan_id=scan_id,
        index=index,
        waf_signal=waf_signal,
        automated_validation=automated_validation,
    )
    return next_finding
