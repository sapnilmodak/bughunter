"""
Live validation of a SaaS threat-model threat.

Closes the validation loop: take a candidate threat, resolve the concrete
endpoint recon recorded for it, and - only if that target is in the
authorized-targets allowlist - run the matching engine against it and report
validated / refuted with evidence. The authorization gate is hard: an
unauthorized target is never contacted.

Only generically-runnable classes are automated (SQL injection on a
parameterised endpoint today); everything else returns a manual-gate outcome
rather than faking a result.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# STRIDE categories we can exercise with an automated, non-destructive check.
_SQLI_STRIDE = {"Tampering", "Information Disclosure"}


def _nodes_by_id(model: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {n.get("id"): n for n in (model.get("dfd") or {}).get("nodes", [])}


def _target_for_threat(model: Dict[str, Any], threat: Dict[str, Any]) -> Optional[str]:
    """The concrete endpoint URL recon recorded for this threat, if any."""
    nodes = _nodes_by_id(model)
    element = nodes.get(threat.get("element_id"))
    if element:
        url = (element.get("meta") or {}).get("url")
        if url:
            return str(url)
    # Fall back to the first evidence endpoint node that carries a URL.
    for node in (model.get("dfd") or {}).get("nodes", []):
        if node.get("kind") == "endpoint":
            url = (node.get("meta") or {}).get("url")
            if url:
                return str(url)
    return None


def _guess_param(url: str) -> Optional[str]:
    params = parse_qs(urlparse(url).query)
    if params:
        return sorted(params.keys())[0]
    return None


def _can_sqli(threat: Dict[str, Any]) -> bool:
    return threat.get("stride") in _SQLI_STRIDE


async def validate_threat(
    model: Dict[str, Any],
    threat: Dict[str, Any],
    authorized_repo: Any,
    http_config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run a gated, non-destructive validation for one threat.

    Returns ``{ran, outcome, reason, target, engine, evidence}``. ``outcome`` is
    one of: validated, refuted, unauthorized, no_target, manual, error.
    """
    target = _target_for_threat(model, threat)
    if not target:
        return {"ran": False, "outcome": "no_target", "target": None,
                "reason": "No concrete endpoint URL in the model's evidence to validate against."}

    authorized, _row = await authorized_repo.is_authorized(target)
    if not authorized:
        return {"ran": False, "outcome": "unauthorized", "target": target,
                "reason": "Target is not in the authorized-targets allowlist; validation refused (no request sent)."}

    if _can_sqli(threat):
        return await _run_sqli(target, http_config)

    return {"ran": False, "outcome": "manual", "target": target,
            "reason": f"No automated validator for a {threat.get('stride')} threat on this element; manual validation required."}


async def _run_sqli(target: str, http_config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    from siorf.attack_engine.sqli_engine import SQLIEngine

    param = _guess_param(target) or "id"
    base = target.split("?", 1)[0]
    engine = SQLIEngine(config={"http": http_config or {}})
    try:
        finding = await engine.test(base, param)
        if finding:
            return {"ran": True, "outcome": "validated", "target": target, "engine": "sqli",
                    "evidence": finding, "param": param,
                    "reason": f"SQL injection confirmed on parameter '{param}'."}
        return {"ran": True, "outcome": "refuted", "target": target, "engine": "sqli", "param": param,
                "reason": f"No SQL injection observed on parameter '{param}'."}
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"SQLi validation run failed for {target}: {exc}")
        return {"ran": False, "outcome": "error", "target": target, "engine": "sqli", "reason": str(exc)}
    finally:
        try:
            await engine.http_client.close()
        except Exception:  # noqa: BLE001
            pass


# Outcome -> threat status for the tracking registry.
OUTCOME_TO_STATUS: Dict[str, Optional[str]] = {
    "validated": "validated",
    "refuted": "refuted",
    "unauthorized": None,
    "no_target": None,
    "manual": None,
    "error": None,
}
