"""
HTTP fuzz engine — bounded requests with evidence (authorized testing only).
"""

from __future__ import annotations

import json
import re
import time
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def _payloads_path() -> Path:
    return Path(__file__).resolve().parent / "payloads.json"


def load_payloads() -> Dict[str, List[str]]:
    with _payloads_path().open(encoding="utf-8") as f:
        return json.load(f)


class APIFuzzEngine:
    def __init__(self, max_requests: int = 30) -> None:
        self.max_requests = max(1, min(max_requests, 200))
        self._payloads = load_payloads()

    async def fuzz_endpoint(
        self,
        url: str,
        method: str = "GET",
        fuzz_kinds: Optional[List[str]] = None,
        headers: Optional[Dict[str, str]] = None,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        kinds = fuzz_kinds or ["sqli", "xss", "idor"]
        client = HTTPClient(config={"timeout": 15, "max_retries": 0})
        results: List[Dict[str, Any]] = []
        parsed = urlparse(url)
        base_query = dict(parse_qsl(parsed.query, keep_blank_values=True))
        hdrs = dict(headers) if headers else {}
        jb = dict(json_body) if json_body else None
        m_upper = method.upper()

        try:
            baseline = await _http_call(client, m_upper, url, headers=hdrs, json_body=jb)
            baseline_summary = _summarize_response(baseline)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Baseline request failed: %s", exc)
            baseline_summary = {"error": str(exc)}

        count = 0
        for kind in kinds:
            if count >= self.max_requests:
                break
            for payload in self._payloads.get(kind, [])[:5]:
                if count >= self.max_requests:
                    break
                mutated_url = _inject_query(url, base_query, payload)
                try:
                    resp = await _http_call(
                        client, m_upper, mutated_url, headers=hdrs, json_body=jb
                    )
                    diff = _diff_hint(baseline_summary, _summarize_response(resp))
                    results.append(
                        {
                            "kind": kind,
                            "request_url": mutated_url,
                            "status_code": resp.status_code,
                            "diff_hint": diff,
                            "body_snippet": (resp.body or b"")[:500].decode(errors="replace"),
                        }
                    )
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        {
                            "kind": kind,
                            "request_url": mutated_url,
                            "error": str(exc),
                        }
                    )
                count += 1

        idor_bundle: Dict[str, Any] = {}
        if "idor" in kinds and not baseline_summary.get("error"):
            if m_upper == "GET":
                idor_bundle["query_numeric"] = await _idor_numeric_walk(
                    client, url, baseline_summary, hdrs
                )
                idor_bundle["query_uuid"] = await _idor_uuid_walk(
                    client, url, baseline_summary, hdrs
                )
            if m_upper == "POST" and jb:
                idor_bundle["json_body"] = await _idor_json_post_walk(
                    client, url, baseline_summary, hdrs, jb
                )

        out: Dict[str, Any] = {
            "target": {
                "url": url,
                "method": m_upper,
                "headers": hdrs,
                "json_body": jb,
            },
            "baseline": baseline_summary,
            "attempts": results,
            "generated_at": time.time(),
        }
        if idor_bundle:
            out["idor_analysis"] = idor_bundle
        return out

    async def fuzz_from_endpoints_file(self, endpoints_json: str) -> Dict[str, Any]:
        from siorf.api_fuzzer.endpoint_parser import load_endpoints_json

        entries = load_endpoints_json(endpoints_json)
        out: List[Dict[str, Any]] = []
        for entry in entries[:10]:
            u = str(entry.get("url") or entry.get("path") or "")
            if not u.startswith("http"):
                continue
            m = str(entry.get("method") or "GET")
            out.append(await self.fuzz_endpoint(u, m))
        return {"version": 1, "results": out}


async def _http_call(
    client: HTTPClient,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    json_body: Optional[Dict[str, Any]] = None,
) -> Any:
    m = method.upper()
    h = headers or {}
    jb = json_body if json_body is not None else {}
    if m == "GET":
        return await client.get(url, headers=h)
    if m == "POST":
        return await client.post(url, json=jb if jb else None, headers=h)
    if m == "PUT":
        return await client.put(url, json=jb if jb else None, headers=h)
    if m == "PATCH":
        return await client.patch(url, json=jb if jb else None, headers=h)
    if m == "DELETE":
        if hasattr(client, "delete"):
            return await client.delete(url, headers=h)
        return await client.get(url, headers=h)
    return await client.get(url, headers=h)


def _inject_query(url: str, base: Dict[str, str], payload: str) -> str:
    parsed = urlparse(url)
    q = deepcopy(base)
    if not q:
        q = {"id": "1"}
    first_key = next(iter(q.keys()))
    q[first_key] = payload
    new_query = urlencode(list(q.items()))
    return urlunparse(parsed._replace(query=new_query))


def _summarize_response(resp: Any) -> Dict[str, Any]:
    body = (resp.body or b"")[:2000]
    return {
        "status_code": resp.status_code,
        "length": len(resp.body or b""),
        "body_snippet": body.decode(errors="replace"),
    }


_NUMERIC_ID_KEYS = re.compile(r"^(id|user_id|uid|account_id|order_id|record_id|pk)$", re.I)


def _find_numeric_id_param(query: Dict[str, str]) -> Optional[Tuple[str, int]]:
    for key, val in query.items():
        if str(val).isdigit() and _NUMERIC_ID_KEYS.match(str(key).strip()):
            return str(key), int(val, 10)
    for key, val in query.items():
        if str(val).isdigit():
            return str(key), int(val, 10)
    return None


def _replace_query_param(url: str, param: str, new_val: str) -> str:
    parsed = urlparse(url)
    q = dict(parse_qsl(parsed.query, keep_blank_values=True))
    q[param] = new_val
    new_query = urlencode(list(q.items()))
    return urlunparse(parsed._replace(query=new_query))


_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.I,
)


def _find_uuid_param(query: Dict[str, str]) -> Optional[Tuple[str, str]]:
    for key, val in query.items():
        v = str(val).strip()
        if _UUID_RE.match(v):
            return str(key), v
    return None


async def _idor_uuid_walk(
    client: HTTPClient,
    url: str,
    baseline_summary: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Swap UUID query values for alternate UUIDs (heuristic IDOR signal)."""
    parsed = urlparse(url)
    base_q = dict(parse_qsl(parsed.query, keep_blank_values=True))
    found = _find_uuid_param(base_q)
    if not found:
        return {
            "assessment": "inconclusive",
            "narrative": "No UUID-shaped query parameter detected for IDOR walk.",
            "steps": [],
        }
    param, u = found
    h = headers or {}
    steps: List[Dict[str, Any]] = []
    narratives: List[str] = []
    baseline_len = baseline_summary.get("length")

    alternates = (
        ("nil_uuid", "00000000-0000-0000-0000-000000000000"),
        ("alt_uuid", "11111111-1111-1111-1111-111111111111"),
    )
    for label, new_u in alternates:
        mutated = _replace_query_param(url, param, new_u)
        try:
            resp = await client.get(mutated, headers=h)
            summ = _summarize_response(resp)
            delta = 0
            if baseline_len is not None and summ.get("length") is not None:
                delta = int(summ["length"]) - int(baseline_len)
            steps.append(
                {
                    "label": label,
                    "request_url": mutated,
                    "status_code": summ.get("status_code"),
                    "length_delta": delta,
                    "body_changed": _body_changed(baseline_summary, summ),
                }
            )
            narratives.append(
                f"{param}={u[:8]}… → {label}: status {summ.get('status_code')}, Δlen {delta}"
            )
        except Exception as exc:  # noqa: BLE001
            steps.append({"label": label, "request_url": mutated, "error": str(exc)})

    assessment = _assess_idor(baseline_summary, steps)

    param_narrative = f"/…?{param}=<uuid> → alternate UUID"
    if assessment == "idor_candidate":
        story = (
            f"{param_narrative}: another identifier returned a different successful response — "
            "IDOR candidate, unconfirmed (verify with a second authorized account)."
        )
    else:
        story = f"{param_narrative}: no strong automatic signal; {('; '.join(narratives)) if narratives else 'single object only.'}"

    return {
        "assessment": assessment,
        "parameter": param,
        "baseline_value": u,
        "narrative": story,
        "steps": steps,
    }


def _find_json_id_key(body: Dict[str, Any]) -> Optional[Tuple[str, int]]:
    for key, val in body.items():
        if _NUMERIC_ID_KEYS.match(str(key).strip()) and str(val).isdigit():
            return str(key), int(str(val), 10)
    for key, val in body.items():
        if str(val).isdigit():
            return str(key), int(str(val), 10)
    return None


async def _idor_json_post_walk(
    client: HTTPClient,
    url: str,
    baseline_summary: Dict[str, Any],
    headers: Dict[str, str],
    json_body: Dict[str, Any],
) -> Dict[str, Any]:
    found = _find_json_id_key(json_body)
    if not found:
        return {
            "assessment": "inconclusive",
            "narrative": "No numeric id-like field in JSON body for IDOR walk.",
            "steps": [],
        }
    param, n = found
    steps: List[Dict[str, Any]] = []
    baseline_len = baseline_summary.get("length")

    for label, nv in (("id_plus_one", n + 1), ("id_minus_one", max(0, n - 1))):
        mutated_body = {**json_body, param: nv}
        try:
            resp = await client.post(url, json=mutated_body, headers=headers)
            summ = _summarize_response(resp)
            delta = 0
            if baseline_len is not None and summ.get("length") is not None:
                delta = int(summ["length"]) - int(baseline_len)
            steps.append(
                {
                    "label": label,
                    "json_body": mutated_body,
                    "status_code": summ.get("status_code"),
                    "length_delta": delta,
                    "body_changed": _body_changed(baseline_summary, summ),
                }
            )
        except Exception as exc:  # noqa: BLE001
            steps.append({"label": label, "json_body": {**json_body, param: nv}, "error": str(exc)})

    assessment = _assess_idor(baseline_summary, steps)

    param_narrative = f"JSON {param}={n} → {param}=n±1"
    if assessment == "idor_candidate":
        story = (
            f"{param_narrative}: another identifier returned a different successful response — "
            "IDOR candidate, unconfirmed (verify with a second authorized account)."
        )
    else:
        story = f"{param_narrative}: inconclusive from automation."

    return {
        "assessment": assessment,
        "field": param,
        "baseline_value": n,
        "narrative": story,
        "steps": steps,
    }


async def _idor_numeric_walk(
    client: HTTPClient,
    url: str,
    baseline_summary: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Walk adjacent numeric IDs; emit narrative + structured assessment (heuristic)."""
    parsed = urlparse(url)
    base_q = dict(parse_qsl(parsed.query, keep_blank_values=True))
    found = _find_numeric_id_param(base_q)
    if not found:
        return {
            "assessment": "inconclusive",
            "narrative": "No numeric query parameter detected for IDOR walk (expected id, user_id, etc.).",
            "steps": [],
        }
    param, n = found
    steps: List[Dict[str, Any]] = []
    narratives: List[str] = []
    h = headers or {}

    baseline_len = baseline_summary.get("length")

    for label, nv in (("id_plus_one", str(n + 1)), ("id_minus_one", str(max(0, n - 1)))):
        mutated = _replace_query_param(url, param, nv)
        try:
            resp = await client.get(mutated, headers=h)
            summ = _summarize_response(resp)
            delta = 0
            if baseline_len is not None and summ.get("length") is not None:
                delta = int(summ["length"]) - int(baseline_len)
            steps.append(
                {
                    "label": label,
                    "request_url": mutated,
                    "status_code": summ.get("status_code"),
                    "length": summ.get("length"),
                    "length_delta_vs_baseline": delta,
                    "body_snippet": (summ.get("body_snippet") or "")[:400],
                    "body_changed": _body_changed(baseline_summary, summ),
                }
            )
            narratives.append(
                f"{mutated.split('?', 1)[-1]} → HTTP {summ.get('status_code')} len={summ.get('length')} (Δ{delta:+d} vs baseline)"
            )
        except Exception as exc:  # noqa: BLE001
            steps.append({"label": label, "request_url": mutated, "error": str(exc)})
            narratives.append(f"{label}: error {exc}")

    assessment = _assess_idor(baseline_summary, steps)

    param_narrative = f"/…?{param}={n} → {param}={n + 1}"
    if assessment == "idor_candidate":
        story = (
            f"{param_narrative}: another identifier returned a different successful response — "
            "IDOR candidate, unconfirmed; manual confirmation with a second account required."
        )
    else:
        story = f"{param_narrative}: no strong automatic signal; {('; '.join(narratives)) if narratives else 'single object only.'}"

    return {
        "assessment": assessment,
        "parameter": param,
        "baseline_value": n,
        "narrative": story,
        "steps": steps,
    }


_NOT_AN_OBJECT = re.compile(
    r"not found|no such|does not exist|forbidden|unauthori[sz]ed|access denied|permission denied",
    re.I,
)


def _body_changed(baseline: Dict[str, Any], current: Dict[str, Any]) -> bool:
    return (baseline.get("length"), baseline.get("body_snippet")) != (
        current.get("length"), current.get("body_snippet")
    ) and not _NOT_AN_OBJECT.search((current.get("body_snippet") or "")[:500])


def _assess_idor(baseline: Dict[str, Any], steps: List[Dict[str, Any]]) -> str:
    """
    A single account can never confirm IDOR. "idor_candidate" requires a
    successful baseline and another identifier returning a different successful
    object; errors, 404s and length changes on failures are inconclusive.
    """
    if not 200 <= int(baseline.get("status_code") or 0) < 300:
        return "inconclusive"
    for step in steps:
        if not step.get("error") and 200 <= int(step.get("status_code") or 0) < 300 and step.get("body_changed"):
            return "idor_candidate"
    return "inconclusive"


def _diff_hint(baseline: Dict[str, Any], current: Dict[str, Any]) -> str:
    if baseline.get("error"):
        return "baseline_error"
    b_len = baseline.get("length")
    c_len = current.get("length")
    b_code = baseline.get("status_code")
    c_code = current.get("status_code")
    hints = []
    if b_code != c_code:
        hints.append(f"status {b_code}->{c_code}")
    if b_len is not None and c_len is not None and abs(int(c_len) - int(b_len)) > 20:
        hints.append(f"length delta {int(c_len) - int(b_len)}")
    return ", ".join(hints) if hints else "no_obvious_delta"

