"""Assess existing transport observations without sending requests."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit


_TLS_PROFILES = {
    "weak_tls_protocol": ("transport.protocol", "Legacy TLS protocol", {
        "protocol_downgrade_accepted": ("protocol", "Accepted protocol"),
    }),
    "weak_tls_cipher": ("transport.cipher", "Weak TLS cipher", {
        "weak_cipher_accepted": ("cipher_suite", "Negotiated cipher"),
    }),
    "invalid_tls_certificate": ("transport.certificate", "TLS certificate", {
        "certificate_expired": ("expired_on", "Expired at"),
        "certificate_expiring_soon": ("expires_on", "Expires at"),
        "self_signed_certificate": ("subject", "Certificate subject"),
        "hostname_mismatch": ("requested_host", "Requested hostname"),
    }),
}
_HSTS_ISSUES = {
    "hsts_not_set": "The captured HTTPS response omitted Strict-Transport-Security.",
    "hsts_disabled": "The captured HTTPS response set an HSTS max-age of zero.",
    "hsts_short_max_age": "The captured HTTPS response set an HSTS max-age below the scanner policy.",
}


def assess_transport(finding: dict[str, Any], response: Any = None) -> dict[str, Any] | None:
    kind = finding.get("vulnerability") or finding.get("type")
    if not isinstance(kind, str):
        return None
    evidence = finding.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    endpoint = finding.get("endpoint")
    observation = evidence.get("transport_observation")
    if not isinstance(observation, dict):
        observation = response if isinstance(response, dict) else finding.get("response")
    observation = observation if isinstance(observation, dict) else {}
    # A response from a different URL may be the result of a followed redirect.
    status = observation.get("status_code") if observation.get("url") == endpoint and endpoint else None
    if type(status) is not int or not 100 <= status <= 599:
        status = None

    if kind == "insecure_transport":
        profile, title = "transport.http_cleartext", "HTTP transport"
        next_step = "Review the exact HTTP endpoint and record its response status and redirect scheme."
        if status is None or not _is_url(endpoint, "http"):
            return _assessment(profile, title, "signal_only", "URL discovery",
                               "The scanner flagged an HTTP URL. No response was captured for that URL.", next_step)
        facts = {"HTTP status": status}
        headers = observation.get("headers")
        headers = {str(key).lower(): value for key, value in headers.items()} if isinstance(headers, dict) else {}
        if observation.get("challenge_observed") is True or _is_challenge(headers) or status == 429:
            return _assessment(profile, title, "inconclusive", "HTTP response",
                               "The captured response showed a challenge or rate limit.", next_step, facts)
        if status in {301, 302, 303, 307, 308} and (
            observation.get("redirect_scheme") == "https" or _is_url(headers.get("location"), "https")
        ):
            return _assessment(profile, title, "https_redirect_observed", "HTTP response",
                               "The HTTP response redirected to an HTTPS URL.",
                               "Review whether the destination is the intended HTTPS origin.",
                               {**facts, "Redirect scheme": "https"})
        body = observation.get("body")
        has_body = observation.get("body_present") is True or (isinstance(body, (str, bytes)) and bool(body))
        if 200 <= status < 300 and status not in {204, 205} and has_body:
            return _assessment(profile, title, "evidence_confirmed", "HTTP response",
                               "An HTTP response with a body was captured over cleartext.",
                               "Review what the response exposes and whether it contains sensitive content.", facts)
        return _assessment(profile, title, "inconclusive", "HTTP response",
                           "A response was captured. It did not establish an HTTPS redirect or cleartext content.",
                           next_step, facts)

    if kind == "missing_hsts":
        profile, title = "transport.hsts", "HSTS policy"
        next_step = "Review Strict-Transport-Security on a successful HTTPS response from this endpoint."
        issue = evidence.get("issue")
        if status is not None and (status == 429 or observation.get("challenge_observed") is True):
            return _assessment(profile, title, "inconclusive", "HTTPS response",
                               "The captured response showed a challenge or rate limit.", next_step, {"HTTP status": status})
        if (status is not None and 200 <= status < 300 and _is_url(endpoint, "https")
                and observation.get("hsts_checked") is True and isinstance(issue, str) and issue in _HSTS_ISSUES):
            return _assessment(profile, title, "evidence_confirmed", "HTTPS response", _HSTS_ISSUES[issue],
                               next_step, {"HTTP status": status})
        return _assessment(profile, title, "signal_only", "Scanner finding",
                           "The scanner flagged an HSTS policy issue. A matching HTTPS observation is required.",
                           next_step)

    if kind not in _TLS_PROFILES:
        return None
    profile, title, issues = _TLS_PROFILES[kind]
    next_step = "Review the recorded TLS observation against the approved configuration for this host and port."
    issue = evidence.get("issue")
    field, label = issues.get(issue, (None, None)) if isinstance(issue, str) else (None, None)
    value = evidence.get(field)
    # Certificate subject attributes may contain identifying data. Record only their presence here.
    if field == "subject" and isinstance(value, dict) and value:
        value = "Recorded"
    if isinstance(value, str) and value.strip() and _is_url(endpoint, "https"):
        return _assessment(profile, title, "evidence_confirmed", "TLS scanner observation",
                           f"The scanner recorded a {title.lower()} check result.", next_step, {label: value[:160]})
    return _assessment(profile, title, "signal_only", "Scanner finding",
                       "The finding has no matching TLS observation.", next_step)


def capture_http_observation(endpoint: str, response: Any) -> dict[str, Any] | None:
    """Reduce an existing response to transport facts for the original URL."""
    if not _is_url(endpoint, "http"):
        return None
    if first_redirect := getattr(response, "first_https_redirect", None):
        redirect_url, redirect_status = first_redirect
        if redirect_url == endpoint:
            return {"url": endpoint, "status_code": redirect_status, "redirect_scheme": "https"}
    if response.url != endpoint:
        return None
    headers = {key.lower(): value for key, value in response.headers.items()}
    return {
        "url": endpoint,
        "status_code": response.status_code,
        "body_present": bool(response.body),
        "redirect_scheme": "https" if _is_url(headers.get("location"), "https") else None,
        "challenge_observed": _is_challenge(headers),
    }


def _is_challenge(headers: dict[str, Any]) -> bool:
    return str(headers.get("cf-mitigated", "")).strip().lower() == "challenge"


def _is_url(value: Any, scheme: str) -> bool:
    if not isinstance(value, str):
        return False
    try:
        url = urlsplit(value)
        return url.scheme == scheme and bool(url.hostname)
    except ValueError:
        return False


def _assessment(
    profile: str, title: str, status: str, source: str, summary: str, next_step: str,
    facts: dict[str, str | int] | None = None,
) -> dict[str, Any]:
    return {"profile": profile, "title": title, "status": status, "source": source,
            "summary": summary, "next_step": next_step, "facts": facts or {}}
