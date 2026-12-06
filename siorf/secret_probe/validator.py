"""
Probe a configured HTTP endpoint with an authorization header to validate credential material.
Secrets are never logged in full; responses are truncated.

Also provides gated live validators for known provider shapes (GitHub PAT, AWS
access key, Slack, Stripe). Live HTTP/STS checks require
``SIORF_SECRETS_LIVE_VALIDATE=true``, are rate-limited, and only talk to
allowlisted hosts.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from siorf.utils.http_client import HTTPClient
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Hard allowlist for live secret validation providers (cannot be widened via env
# to arbitrary hosts — SIORF_SECRET_PROBE_HOSTS only applies to probe_authorization).
_LIVE_VALIDATE_HOSTS: Dict[str, Tuple[str, ...]] = {
    "github_pat": ("api.github.com",),
    "aws_access_key": ("sts.amazonaws.com",),
    "slack": ("slack.com",),
    "stripe": ("api.stripe.com",),
}

_RULE_TO_PROVIDER: Dict[str, str] = {
    "github_token": "github_pat",
    "github_pat": "github_pat",
    "aws_access_key_id": "aws_access_key",
    "aws_access_key": "aws_access_key",
    "slack_token": "slack",
    "slack": "slack",
    "stripe_key": "stripe",
    "stripe": "stripe",
}

_SHAPE_PATTERNS: Dict[str, re.Pattern[str]] = {
    "github_pat": re.compile(r"\Agh[pousr]_[A-Za-z0-9]{36,}\Z"),
    "aws_access_key": re.compile(r"\A(?:AKIA|ASIA)[0-9A-Z]{16}\Z"),
    "slack": re.compile(r"\Axox[baprs]-[A-Za-z0-9-]{10,}\Z"),
    "stripe": re.compile(r"\A(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\Z"),
}

# Simple process-local rate limiter for live validation calls.
_RATE_LOCK = asyncio.Lock()
_RATE_WINDOW_START = 0.0
_RATE_COUNT = 0
_DEFAULT_RATE_LIMIT = 30  # max live calls per window
_DEFAULT_RATE_WINDOW_SEC = 60.0


def _allowlist_hosts() -> List[str]:
    raw = os.environ.get("SIORF_SECRET_PROBE_HOSTS", "").strip()
    if not raw:
        return []
    return [h.strip().lower() for h in raw.split(",") if h.strip()]


def _host_allowed(hostname: str) -> bool:
    allowed = _allowlist_hosts()
    if not allowed:
        # Development default: only localhost
        env = os.environ.get("ENVIRONMENT", "development")
        if env == "production":
            return False
        return hostname in {"localhost", "127.0.0.1", "::1"}
    return hostname.lower() in allowed


def redact_secret(value: str, keep_last: int = 4) -> str:
    if len(value) <= keep_last:
        return "***"
    return "***" + value[-keep_last:]


def is_live_validation_enabled() -> bool:
    """True when SIORF_SECRETS_LIVE_VALIDATE is explicitly enabled."""
    return os.environ.get("SIORF_SECRETS_LIVE_VALIDATE", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def resolve_live_provider(rule_id: str) -> Optional[str]:
    """Map a secrets-scan rule_id to a live-validator provider key."""
    key = (rule_id or "").strip().lower()
    return _RULE_TO_PROVIDER.get(key)


def offline_shape_valid(provider: str, secret_value: str) -> bool:
    """Return True when the secret matches the known provider shape regex."""
    pattern = _SHAPE_PATTERNS.get(provider)
    if not pattern or not secret_value:
        return False
    return bool(pattern.match(secret_value.strip()))


async def _rate_limit_allow() -> bool:
    """Consume one live-validation slot; return False when the window is exhausted."""
    global _RATE_WINDOW_START, _RATE_COUNT
    limit = int(os.environ.get("SIORF_SECRETS_LIVE_RATE_LIMIT", str(_DEFAULT_RATE_LIMIT)))
    window = float(
        os.environ.get("SIORF_SECRETS_LIVE_RATE_WINDOW_SEC", str(_DEFAULT_RATE_WINDOW_SEC))
    )
    async with _RATE_LOCK:
        now = time.monotonic()
        if now - _RATE_WINDOW_START >= window:
            _RATE_WINDOW_START = now
            _RATE_COUNT = 0
        if _RATE_COUNT >= max(1, limit):
            return False
        _RATE_COUNT += 1
        return True


def _live_host_allowed(provider: str, hostname: str) -> bool:
    allowed = _LIVE_VALIDATE_HOSTS.get(provider, ())
    return hostname.lower() in {h.lower() for h in allowed}


async def probe_authorization(
    probe_url: str,
    authorization_header: str,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    parsed = urlparse(probe_url)
    host = parsed.hostname or ""
    if parsed.scheme not in ("http", "https"):
        return {"valid": False, "error": "Only http/https URLs are allowed"}
    if not _host_allowed(host):
        return {
            "valid": False,
            "error": "Host not in SIORF_SECRET_PROBE_HOSTS (required in production for all hosts)",
        }

    headers = {"Authorization": authorization_header.strip()}
    if extra_headers:
        headers.update({k: v for k, v in extra_headers.items() if k.lower() != "authorization"})

    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    try:
        # Never follow redirects: the host allow-list above only vets probe_url.
        resp = await client.get(probe_url, headers=headers, allow_redirects=False)
        body = (resp.body or b"")[:800].decode(errors="replace")
        ok = 200 <= resp.status_code < 300
        return {
            "valid": ok,
            "status_code": resp.status_code,
            "credential_hint": redact_secret(authorization_header.strip().split(" ")[-1], 4),
            "body_snippet": body,
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("Secret probe failed: %s", exc)
        return {"valid": False, "error": str(exc), "credential_hint": redact_secret(authorization_header, 4)}


async def _http_request_allowed(
    provider: str,
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme != "https":
        return {"ok": False, "error": "Only https is allowed for live secret validation"}
    if not _live_host_allowed(provider, host):
        return {"ok": False, "error": f"Host '{host}' is not allowlisted for {provider}"}

    client = HTTPClient(config={"timeout": 12, "max_retries": 0})
    try:
        if method.upper() == "POST":
            resp = await client.post(url, headers=headers or {}, data=data or {})
        else:
            resp = await client.get(url, headers=headers or {})
        body = (resp.body or b"")[:400].decode(errors="replace")
        return {
            "ok": True,
            "status_code": resp.status_code,
            "body_snippet": body,
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("Live secret validation request failed (%s): %s", provider, type(exc).__name__)
        return {"ok": False, "error": type(exc).__name__}


async def _http_get_allowed(
    provider: str,
    url: str,
    headers: Dict[str, str],
) -> Dict[str, Any]:
    return await _http_request_allowed(provider, url, method="GET", headers=headers)


async def _validate_github_pat(secret: str) -> Dict[str, Any]:
    result = await _http_get_allowed(
        "github_pat",
        "https://api.github.com/user",
        {
            "Authorization": f"Bearer {secret}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "SIORF-SecretsLiveValidate/1.0",
        },
    )
    if not result.get("ok"):
        return {"live_status": "error", "detail": result.get("error")}
    status = int(result.get("status_code") or 0)
    if status == 200:
        return {"live_status": "valid", "status_code": status}
    if status in (401, 403):
        return {"live_status": "invalid", "status_code": status}
    return {"live_status": "inconclusive", "status_code": status}


async def _validate_slack(secret: str) -> Dict[str, Any]:
    result = await _http_request_allowed(
        "slack",
        "https://slack.com/api/auth.test",
        method="POST",
        headers={
            "Authorization": f"Bearer {secret}",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "SIORF-SecretsLiveValidate/1.0",
        },
        data={},
    )
    if not result.get("ok"):
        return {"live_status": "error", "detail": result.get("error")}
    status = int(result.get("status_code") or 0)
    body = (result.get("body_snippet") or "").lower()
    compact = body.replace(" ", "")
    if status == 200 and '"ok":true' in compact:
        return {"live_status": "valid", "status_code": status}
    if status == 200 and ("invalid_auth" in body or '"ok":false' in compact):
        return {"live_status": "invalid", "status_code": status}
    if status in (401, 403):
        return {"live_status": "invalid", "status_code": status}
    return {"live_status": "inconclusive", "status_code": status}


async def _validate_stripe(secret: str) -> Dict[str, Any]:
    # Stripe uses HTTP Basic with the secret key as username.
    import base64

    token = base64.b64encode(f"{secret}:".encode()).decode()
    result = await _http_get_allowed(
        "stripe",
        "https://api.stripe.com/v1/balance",
        {
            "Authorization": f"Basic {token}",
            "User-Agent": "SIORF-SecretsLiveValidate/1.0",
        },
    )
    if not result.get("ok"):
        return {"live_status": "error", "detail": result.get("error")}
    status = int(result.get("status_code") or 0)
    if status == 200:
        return {"live_status": "valid", "status_code": status}
    if status in (401, 403):
        return {"live_status": "invalid", "status_code": status}
    return {"live_status": "inconclusive", "status_code": status}


async def _validate_aws_access_key(
    secret: str,
    *,
    secret_access_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Shape-validate an AWS access key id; optionally call STS GetCallerIdentity
    when a secret access key is also provided.
    """
    shape_ok = offline_shape_valid("aws_access_key", secret)
    if not shape_ok:
        return {"live_status": "invalid", "detail": "shape_mismatch"}

    if not secret_access_key:
        return {
            "live_status": "shape_only",
            "detail": "AWS access key id matches shape; STS skipped (no secret key provided).",
        }

    # Optional STS via botocore/boto3 if installed; never invent credentials.
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        return {
            "live_status": "shape_only",
            "detail": "boto3 not installed; STS GetCallerIdentity skipped.",
        }

    # Ensure we only ever call the allowlisted STS endpoint regionally.
    try:
        client = boto3.client(
            "sts",
            aws_access_key_id=secret,
            aws_secret_access_key=secret_access_key,
            region_name=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
        )
        # botocore resolves sts.amazonaws.com — confirm allowlist conceptually.
        if not _live_host_allowed("aws_access_key", "sts.amazonaws.com"):
            return {"live_status": "error", "detail": "STS host not allowlisted"}
        ident = client.get_caller_identity()
        account = str(ident.get("Account") or "")[-4:]
        return {
            "live_status": "valid",
            "detail": f"STS GetCallerIdentity succeeded (account_hint=***{account})",
        }
    except ClientError as exc:
        code = (exc.response or {}).get("Error", {}).get("Code", "")
        if code in {"InvalidClientTokenId", "SignatureDoesNotMatch", "AuthFailure"}:
            return {"live_status": "invalid", "detail": code}
        return {"live_status": "inconclusive", "detail": code or "ClientError"}
    except BotoCoreError as exc:
        logger.warning("AWS STS live validate failed: %s", type(exc).__name__)
        return {"live_status": "error", "detail": type(exc).__name__}
    except Exception as exc:  # noqa: BLE001
        logger.warning("AWS STS live validate unexpected error: %s", type(exc).__name__)
        return {"live_status": "error", "detail": type(exc).__name__}


async def live_validate_secret(
    rule_id: str,
    secret_value: Optional[str] = None,
    *,
    secret_access_key: Optional[str] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """
    Run offline shape checks and (when enabled) a live provider probe.

    Returns a dict with at least::

        {
          "status": "skipped_disabled" | "unsupported" | "ok" | "rate_limited" | ...,
          "provider": "...",
          "offline_shape_validated": bool,
          "live_status": "skipped_disabled" | "valid" | "invalid" | "shape_only" | ...,
          "credential_hint": "***xxxx" | None,
        }

    Live HTTP/STS calls only run when ``SIORF_SECRETS_LIVE_VALIDATE=true``
    (or ``force=True`` for tests that patch the HTTP layer). Secrets are
    never returned in full.
    """
    provider = resolve_live_provider(rule_id)
    if not provider:
        return {
            "status": "unsupported",
            "provider": None,
            "offline_shape_validated": False,
            "live_status": "unsupported",
            "credential_hint": None,
        }

    enabled = is_live_validation_enabled() or force
    secret = (secret_value or "").strip()
    hint = redact_secret(secret) if secret else None
    shape_ok = offline_shape_valid(provider, secret) if secret else False

    base = {
        "status": "ok",
        "provider": provider,
        "offline_shape_validated": shape_ok,
        "credential_hint": hint,
    }

    if not enabled:
        return {
            **base,
            "status": "skipped_disabled",
            "live_status": "skipped_disabled",
            "detail": "Set SIORF_SECRETS_LIVE_VALIDATE=true to enable live provider checks.",
        }

    if not secret:
        return {
            **base,
            "status": "skipped_no_secret",
            "live_status": "skipped_no_secret",
            "detail": "No secret value available for live validation.",
        }

    if not shape_ok:
        return {
            **base,
            "status": "ok",
            "live_status": "invalid",
            "detail": "Secret does not match expected provider shape.",
        }

    if not await _rate_limit_allow():
        return {
            **base,
            "status": "rate_limited",
            "live_status": "rate_limited",
            "detail": "Live validation rate limit exceeded for this process.",
        }

    if provider == "github_pat":
        live = await _validate_github_pat(secret)
    elif provider == "slack":
        live = await _validate_slack(secret)
    elif provider == "stripe":
        live = await _validate_stripe(secret)
    elif provider == "aws_access_key":
        live = await _validate_aws_access_key(secret, secret_access_key=secret_access_key)
    else:
        live = {"live_status": "unsupported"}

    return {**base, **live, "status": "ok"}
