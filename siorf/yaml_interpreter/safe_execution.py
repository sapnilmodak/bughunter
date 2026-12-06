"""
Safe execution rules for YAML tests.

A YAML test is only executed when it has something that can prove a result:
explicit http:/sequence: blocks with matchers:, or a payload generator that
has a response oracle below. Every request is host-restricted, never follows
redirects, never uses PUT/PATCH/DELETE and never touches destructive-looking
paths. A finding needs a signature that the baseline response did not have.
"""

import hashlib
import json
import random
import re
import secrets
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from siorf.core.models import Finding

# payload.generator -> oracle. Generators not listed here (custom, idor-auto,
# ssrf-auto, file-upload, ...) have no way to prove a hit from one response.
GENERATOR_ORACLES = {
    "xss-auto": "xss",
    "sqli-auto": "sqli",
    "command-auto": "command-injection",
    "template-injection": "template-injection",
    "xxe": "xxe",
}

SAFE_METHODS = ("GET", "HEAD", "POST")

_DESTRUCTIVE = re.compile(
    r"delete|destroy|logout|log-out|signout|sign-out|shutdown|purge|truncate|deactivate|unsubscribe"
    r"|(?<![a-z])(?:remove|drop|reset|reboot|revoke|terminate|kill|wipe)(?![a-z])",
    re.IGNORECASE,
)

_SIGNATURES = {
    "command-injection": re.compile(r"uid=\d+\([^)\s]*\)\s+gid=\d+"),
    "xxe": re.compile(r"root:[^:\r\n]*:0:0:"),
}


def classify(test: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """Return (kind, "") when the test can be executed, else (None, reason)."""
    if (test.get("test") or {}).get("type") == "binary_analysis":
        if (test.get("target") or {}).get("binary"):
            return "binary", ""
        return None, "binary test without target.binary"
    if test.get("http") or test.get("sequence"):
        if test.get("matchers"):
            return "matchers", ""
        return None, "http/sequence test without matchers"
    generator = str((test.get("payload") or {}).get("generator") or "none")
    oracle = GENERATOR_ORACLES.get(generator)
    if oracle:
        return oracle, ""
    return None, f"no verifiable check for generator '{generator}'"


def execution_signature(test: Dict[str, Any]) -> str:
    """Hash of what actually changes the requests sent and the verdict."""
    kind, _ = classify(test)
    target = test.get("target") or {}
    methods = target.get("method", "*")
    methods = [methods] if isinstance(methods, str) else list(methods or [])
    body: Dict[str, Any] = {
        "kind": kind,
        "endpoint": target.get("endpoint", "*"),
        "methods": sorted({str(m).upper() for m in methods} & {*SAFE_METHODS, "*"}),
        "parameters": target.get("parameters", ["*"]),
    }
    if kind in ("matchers", "binary"):
        for key in ("target", "http", "sequence", "matchers", "matcher_logic", "analysis", "auth", "access_control"):
            body[key] = test.get(key)
        body["generator"] = (test.get("payload") or {}).get("generator")
        body["family"] = (test.get("test") or {}).get("family")
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def _host(value: str) -> str:
    value = str(value or "").strip()
    if "://" not in value:
        value = f"//{value}"
    try:
        return (urlparse(value).hostname or "").lower()
    except ValueError:
        return ""


def normalize_hosts(values: Iterable[str]) -> List[str]:
    return [host for host in (_host(value) for value in values or []) if host]


def block_reason(method: str, url: str, allowed_hosts: Iterable[str]) -> Optional[str]:
    """Why this request must not be sent, or None when it is allowed."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        return "not an http(s) URL"
    allowed = list(allowed_hosts)
    if not any(
        host == item or (item.startswith("*.") and host.endswith(item[1:])) for item in allowed
    ):
        return f"off-target host {host}"
    if method.upper() not in SAFE_METHODS:
        return f"state-changing method {method.upper()}"
    if _DESTRUCTIVE.search(unquote(f"{parsed.path}?{parsed.query}")):
        return "destructive-looking path"
    return None


def probes(oracle: str) -> List[Tuple[str, Optional[str]]]:
    """(payload, expected marker) pairs. All probes are read-only."""
    if oracle == "xss":
        marker = f"<siorf{secrets.token_hex(4)}>"
        return [(f"\"'>{marker}", marker)]
    if oracle == "sqli":
        return [("'", None), ('"', None), ("')", None)]
    if oracle == "command-injection":
        return [(";id", None), ("|id", None), ("$(id)", None)]
    if oracle == "template-injection":
        a, b = random.randint(1000, 9999), random.randint(1000, 9999)
        return [(f"{{{{{a}*{b}}}}}", str(a * b)), (f"${{{a}*{b}}}", str(a * b))]
    if oracle == "xxe":
        return [(
            '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            "<root>&xxe;</root>",
            None,
        )]
    return []


def _text(response: Any) -> str:
    return (response.body or b"").decode("utf-8", errors="ignore")


def verify(oracle: str, marker: Optional[str], baseline: Any, response: Any, signature_matcher: Any) -> Optional[str]:
    """Return the proof string when the response shows behaviour the baseline lacks."""
    body, base = _text(response), _text(baseline)
    if oracle == "xss":
        content_type = next(
            (v for k, v in (response.headers or {}).items() if k.lower() == "content-type"), ""
        )
        if "html" in content_type.lower() and marker in body and marker not in base:
            return f"unescaped markup reflected: {marker}"
        return None
    if oracle == "sqli":
        before = {m.signature_type for m in signature_matcher.match(baseline)}
        for match in signature_matcher.match(response):
            if match.signature_type.startswith("sql_") and match.signature_type not in before:
                return f"database error appeared: {match.matched_text}"
        return None
    if oracle == "template-injection":
        if marker in body and marker not in base:
            return f"template expression evaluated to {marker}"
        return None
    pattern = _SIGNATURES.get(oracle)
    if pattern:
        found = pattern.search(body)
        if found and not pattern.search(base):
            return f"signature appeared: {found.group(0)}"
    return None


async def run_oracle_probes(
    runner: Any,
    test: Dict[str, Any],
    oracle: str,
    endpoint: str,
    method: str,
    parameters: List[str],
    allowed_hosts: List[str],
    stats: Dict[str, Any],
) -> None:
    """Baseline + probes for each parameter; findings and counts go into stats."""
    method = method.upper()
    reason = block_reason(method, endpoint, allowed_hosts)
    if reason:
        stats["blocked"].append(f"{method} {endpoint}: {reason}")
        return
    parsed = urlparse(endpoint)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    names = list(dict.fromkeys([*parameters, *(name for name, _ in query)]))
    names = names[: int(runner.config.get("max_parameters_per_test", 5))]

    async def send(name: str, value: str) -> Any:
        if runner.rate_limiter:
            await runner.rate_limiter.wait_for_capacity(parsed.netloc)
        stats["requests_sent"] += 1
        if method == "POST":
            return await runner.http_client.post(endpoint, data={name: value}, allow_redirects=False)
        merged = [(k, v) for k, v in query if k != name] + [(name, value)]
        url = urlunparse(parsed._replace(query=urlencode(merged), fragment=""))
        return await runner.http_client.get(url, allow_redirects=False)

    for name in names:
        try:
            baseline = await send(name, "siorfbaseline")
            for payload, marker in probes(oracle):
                response = await send(name, payload)
                stop, why = runner.sensitive_data_detector.should_stop_testing(_text(response), endpoint)
                proof = verify(oracle, marker, baseline, response, runner.signature_matcher)
                if proof:
                    stats["findings"].append(Finding(
                        vulnerability=oracle,
                        endpoint=endpoint,
                        parameter=name,
                        payload=payload,
                        confidence=0.9 if oracle != "xss" else 0.85,
                        evidence={
                            "proof": proof,
                            "baseline_status": baseline.status_code,
                            "response_status": response.status_code,
                            "yaml_test": (test.get("test") or {}).get("id", "unknown"),
                        },
                        method=method,
                        severity="medium" if oracle == "xss" else "high",
                    ))
                if stop:
                    stats["blocked"].append(f"{endpoint}: stopped, sensitive data in response ({why})")
                    return
                if proof:
                    break
        except Exception as exc:  # noqa: BLE001
            stats["errors"].append(f"{method} {endpoint} [{name}]: {type(exc).__name__}: {exc}")
