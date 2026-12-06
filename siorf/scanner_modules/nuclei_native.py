"""
Native Nuclei-template runner.

siorf/yaml_interpreter/rulepack_manager.py already git-syncs configured
repositories (the same clone/pull pattern as siorf/exploitation/
exploitdb_sync.py) into storage/rulepacks/active_nuclei/ when a synced YAML
file matches nuclei's schema (id:/info:/http:) rather than SIORF's own
(test:/payload:/detection:). This module is the adapter that was missing:
it parses real nuclei templates directly (no lossy conversion into SIORF's
schema) and executes their `http` blocks against a target, matching
sqli_engine.py's existing convention of using SIORF's HTTPClient for actual
network I/O.

Scope, stated plainly: this supports the `http` protocol type only (the
large majority of real-world nuclei-templates) and the four most common
matcher types - word, regex, status, size - combined via matchers-condition
(and/or) and each matcher's own internal condition (and/or). Templates
relying solely on the `dsl` (embedded expression language) or `binary`
matcher types, or the `dns`/`tcp`/`network`/`code`/`workflow` protocol
blocks, are skipped with an explicit "unsupported" reason rather than
mis-evaluated - reporting nothing is safer than reporting a wrong verdict.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from siorf.utils.http_client import HTTPClient, HTTPResponse
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_SUPPORTED_MATCHER_TYPES = {"word", "regex", "status", "size"}


class NucleiTemplateParseError(ValueError):
    pass


def discover_templates(active_dir_nuclei: Path) -> List[Path]:
    if not active_dir_nuclei.exists():
        return []
    return sorted(list(active_dir_nuclei.rglob("*.yaml")) + list(active_dir_nuclei.rglob("*.yml")))


def load_template(path: Path) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or "id" not in data or "info" not in data:
        raise NucleiTemplateParseError(f"{path}: missing required id:/info: keys")
    return data


def template_tags(template: Dict[str, Any]) -> List[str]:
    info = template.get("info") or {}
    raw = info.get("tags") or ""
    if isinstance(raw, list):
        return [str(t).strip().lower() for t in raw if str(t).strip()]
    return [t.strip().lower() for t in str(raw).split(",") if t.strip()]


def template_severity(template: Dict[str, Any]) -> str:
    info = template.get("info") or {}
    severity = str(info.get("severity") or "info").lower()
    return severity if severity in {"critical", "high", "medium", "low", "info"} else "info"


def _http_blocks(template: Dict[str, Any]) -> List[Dict[str, Any]]:
    blocks = template.get("http")
    if blocks is None:
        return []
    if isinstance(blocks, dict):
        return [blocks]
    if isinstance(blocks, list):
        return [b for b in blocks if isinstance(b, dict)]
    return []


def is_supported(template: Dict[str, Any]) -> bool:
    """True only for templates this runner can safely evaluate - an http
    block present, and at least one matcher of a supported type (or no
    matchers at all, which nuclei treats as "match on 2xx by convention" -
    conservatively treated here as unsupported instead, since guessing a
    default matcher is exactly the kind of behavior that produces false
    positives).

    Templates using `flow:` (multi-request conditional logic, e.g.
    `http(1) && http(2)` where block 1 is only a precondition gate for
    block 2) are explicitly rejected here - confirmed via a real live test
    against github.com/projectdiscovery/nuclei-templates'
    CVE-2021-37598.yaml, whose block 1 (`GET /wp-json` matching on 404,
    `internal: true`) matches essentially any server lacking that path in
    isolation. Evaluating each http block independently (this runner's
    model) is correct for ordinary multi-block templates - trying several
    candidate request shapes for the same check - but wrong for flow-
    controlled ones, where block 1 matching alone must never stand in for
    the whole template. Any matcher marked `internal: true` is rejected for
    the same reason: it exists specifically to gate a later step, not to
    produce a finding by itself.
    """
    if template.get("flow"):
        return False
    http_blocks = _http_blocks(template)
    if not http_blocks:
        return False
    for block in http_blocks:
        matchers = block.get("matchers") or []
        if not matchers:
            return False
        for matcher in matchers:
            if not isinstance(matcher, dict) or matcher.get("type") not in _SUPPORTED_MATCHER_TYPES:
                return False
            if matcher.get("internal"):
                return False
    return True


def _resolve_variables(value: str, base_url: str) -> str:
    return (
        value.replace("{{BaseURL}}", base_url)
        .replace("{{Hostname}}", _hostname(base_url))
        .replace("{{RootURL}}", base_url)
    )


def _hostname(base_url: str) -> str:
    from urllib.parse import urlparse
    parsed = urlparse(base_url)
    return parsed.netloc or base_url


def _match_word(matcher: Dict[str, Any], haystack: str) -> bool:
    words = matcher.get("words") or []
    condition = str(matcher.get("condition", "or")).lower()
    hits = [str(w) in haystack for w in words]
    result = all(hits) if condition == "and" else any(hits)
    return not result if matcher.get("negative") else result


def _match_regex(matcher: Dict[str, Any], haystack: str) -> bool:
    patterns = matcher.get("regex") or []
    condition = str(matcher.get("condition", "or")).lower()
    hits = []
    for pattern in patterns:
        try:
            hits.append(bool(re.search(pattern, haystack)))
        except re.error:
            hits.append(False)
    result = all(hits) if condition == "and" and hits else any(hits)
    return not result if matcher.get("negative") else result


def _match_status(matcher: Dict[str, Any], response: HTTPResponse) -> bool:
    statuses = matcher.get("status") or []
    result = response.status_code in {int(s) for s in statuses}
    return not result if matcher.get("negative") else result


def _match_size(matcher: Dict[str, Any], response: HTTPResponse) -> bool:
    sizes = matcher.get("size") or []
    body_len = len(response.body or b"")
    result = body_len in {int(s) for s in sizes}
    return not result if matcher.get("negative") else result


def _matcher_haystack(matcher: Dict[str, Any], response: HTTPResponse) -> str:
    part = str(matcher.get("part", "body")).lower()
    body = (response.body or b"").decode("utf-8", errors="ignore")
    if part == "header":
        return "\n".join(f"{k}: {v}" for k, v in (response.headers or {}).items())
    if part == "all":
        headers_text = "\n".join(f"{k}: {v}" for k, v in (response.headers or {}).items())
        return f"{headers_text}\n{body}"
    return body


def evaluate_matcher(matcher: Dict[str, Any], response: HTTPResponse) -> bool:
    matcher_type = matcher.get("type")
    if matcher_type == "word":
        return _match_word(matcher, _matcher_haystack(matcher, response))
    if matcher_type == "regex":
        return _match_regex(matcher, _matcher_haystack(matcher, response))
    if matcher_type == "status":
        return _match_status(matcher, response)
    if matcher_type == "size":
        return _match_size(matcher, response)
    return False  # unreachable when is_supported() gated the template first


def evaluate_matchers(block: Dict[str, Any], response: HTTPResponse) -> bool:
    matchers = block.get("matchers") or []
    condition = str(block.get("matchers-condition", "or")).lower()
    results = [evaluate_matcher(m, response) for m in matchers]
    return all(results) if condition == "and" else any(results)


async def run_http_block(
    http_client: HTTPClient, block: Dict[str, Any], base_url: str
) -> Optional[HTTPResponse]:
    method = str(block.get("method", "GET")).upper()
    paths = block.get("path") or [base_url]
    if isinstance(paths, str):
        paths = [paths]
    url = _resolve_variables(str(paths[0]), base_url)

    headers = {
        str(k): _resolve_variables(str(v), base_url)
        for k, v in (block.get("headers") or {}).items()
    }
    raw_body = block.get("body")
    body = _resolve_variables(str(raw_body), base_url) if raw_body else None

    return await http_client._request(method, url, data=body, headers=headers or None)


async def evaluate_template(
    http_client: HTTPClient, template: Dict[str, Any], base_url: str
) -> Optional[Dict[str, Any]]:
    """Run every http block; return match evidence for the first block that
    matches (matching nuclei's own single-finding-per-template convention
    for the common case), or None if nothing matched."""
    for block in _http_blocks(template):
        try:
            response = await run_http_block(http_client, block, base_url)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"nuclei_native: request failed for template {template.get('id')}: {exc}")
            continue
        if response is None:
            continue
        if evaluate_matchers(block, response):
            return {
                "matched_status": response.status_code,
                "matched_length": len(response.body or b""),
                "matched_snippet": (response.body or b"")[:300].decode("utf-8", errors="ignore"),
            }
    return None
