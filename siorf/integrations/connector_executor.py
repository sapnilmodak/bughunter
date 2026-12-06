"""
Integration connectivity probes — real HTTP/SMTP where applicable; 74 type slugs via registry.
"""

from __future__ import annotations

import asyncio
import base64
import json
import socket
from typing import Any, Callable, Dict, Optional

from siorf.integrations.connectors_registry import handler_for_type
from siorf.integrations.jira import JIRAIntegration
from siorf.integrations.slack import SlackIntegration
from siorf.utils.safe_http import SafeHTTPClient as HTTPClient, resolve_allowed  # settings-supplied URLs: SSRF-protected
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def _snippet(body: bytes, n: int = 400) -> str:
    return (body or b"")[:n].decode(errors="replace")


def normalize_jira_config(config: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "jira_url": config.get("jira_url") or config.get("url") or "",
        "jira_email": config.get("jira_email") or config.get("username") or "",
        "jira_api_token": config.get("jira_api_token") or config.get("api_token") or "",
        "jira_project_key": config.get("jira_project_key") or config.get("project_key") or "",
    }


async def test_integration_connection(integration_type: str, config: Dict[str, Any]) -> Dict[str, Any]:
    itype = (integration_type or "").lower().strip()
    handler = handler_for_type(itype)
    fn = _HANDLERS.get(handler) or _generic_http
    try:
        return await fn(itype, dict(config))
    except Exception as exc:  # noqa: BLE001
        logger.warning("Connector %s (%s) failed: %s", itype, handler, exc)
        return {"success": False, "message": str(exc), "http_status": None, "handler": handler}


async def _jira(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    cfg = normalize_jira_config(config)
    jira = JIRAIntegration(config=cfg)
    if not jira.enabled:
        return {
            "success": False,
            "message": "JIRA: set url, username, api_token",
            "http_status": None,
            "handler": "jira",
        }
    url = (jira.jira_url or "").rstrip("/") + "/rest/api/3/myself"
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    token = f"{jira.jira_email}:{jira.jira_api_token}".encode()
    headers = {"Authorization": "Basic " + base64.b64encode(token).decode()}
    resp = await client.get(url, headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "JIRA /myself OK" if ok else f"JIRA status {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "jira",
    }


async def _slack_webhook(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    webhook = config.get("webhook_url") or config.get("slack_webhook_url")
    if not webhook:
        return {"success": False, "message": "Missing webhook_url", "http_status": None, "handler": "slack_webhook"}
    slack = SlackIntegration(webhook_url=webhook, config=config.get("slack_http") or {})
    sent = await slack.send_message("SIORF connector test")
    return {
        "success": sent,
        "message": "Slack webhook OK" if sent else "Slack rejected",
        "http_status": 200 if sent else None,
        "handler": "slack_webhook",
    }


async def _teams_webhook(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    url = config.get("webhook_url") or config.get("url")
    if not url:
        return {"success": False, "message": "Missing webhook_url", "http_status": None, "handler": "teams_webhook"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    payload = {"text": "SIORF Teams connector test"}
    resp = await client.post(url, json=payload)
    ok = resp.status_code < 400
    return {
        "success": ok,
        "message": f"Teams HTTP {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "teams_webhook",
    }


async def _discord_webhook(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    url = config.get("webhook_url") or config.get("url")
    if not url:
        return {"success": False, "message": "Missing webhook_url", "http_status": None, "handler": "discord_webhook"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    resp = await client.post(url, json={"content": "SIORF Discord test"})
    ok = resp.status_code in (200, 204)
    return {
        "success": ok,
        "message": f"Discord HTTP {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "discord_webhook",
    }


async def _smtp(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    host = config.get("smtp_host") or config.get("host")
    port = int(config.get("smtp_port") or config.get("port") or 587)
    if not host:
        return {"success": False, "message": "Missing smtp_host", "http_status": None, "handler": "smtp"}

    def _try_connect(address: str) -> None:
        with socket.create_connection((address, port), timeout=10):
            pass

    try:
        addresses = await resolve_allowed(str(host), port)         # same destination policy as HTTP: this probe must not be a port scanner of internal networks
        await asyncio.to_thread(_try_connect, addresses[0][1])
        return {
            "success": True,
            "message": f"TCP connect OK to {host}:{port}",
            "http_status": None,
            "response_saved": "(smtp tcp)",
            "handler": "smtp",
        }
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "message": str(exc), "http_status": None, "handler": "smtp"}


async def _generic_http(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    url = config.get("url") or config.get("endpoint") or config.get("webhook_url")
    if not url:
        return {"success": False, "message": "Missing url/endpoint", "http_status": None, "handler": "generic_http"}
    method = (config.get("method") or "POST").upper()
    headers: Dict[str, str] = {}
    if config.get("headers"):
        raw = config["headers"]
        if isinstance(raw, str):
            try:
                headers.update(json.loads(raw))
            except json.JSONDecodeError:
                pass
        elif isinstance(raw, dict):
            headers.update({str(k): str(v) for k, v in raw.items()})
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    body = config.get("body")
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except json.JSONDecodeError:
            body = {"text": body}
    try:
        if method == "GET":
            resp = await client.get(url, headers=headers or None)
        else:
            resp = await client.post(url, json=body if isinstance(body, dict) else {"ping": True}, headers=headers or None)
        ok = resp.status_code < 400
        return {
            "success": ok,
            "message": f"HTTP {resp.status_code}",
            "http_status": resp.status_code,
            "response_saved": _snippet(resp.body),
            "handler": "generic_http",
        }
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "message": str(exc), "http_status": None, "handler": "generic_http"}


async def _github_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    token = config.get("api_token") or config.get("token") or config.get("access_token")
    if not token:
        return {"success": False, "message": "Missing api_token", "http_status": None, "handler": "github_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    resp = await client.get("https://api.github.com/user", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "GitHub user OK" if ok else f"GitHub {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "github_api",
    }


async def _gitlab_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    token = config.get("api_token") or config.get("token")
    base = (config.get("base_url") or "https://gitlab.com").rstrip("/")
    if not token:
        return {"success": False, "message": "Missing api_token", "http_status": None, "handler": "gitlab_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"PRIVATE-TOKEN": token} if config.get("use_private_token") else {"Authorization": f"Bearer {token}"}
    resp = await client.get(f"{base}/api/v4/user", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "GitLab user OK" if ok else f"GitLab {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "gitlab_api",
    }


async def _bitbucket_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    user = config.get("username") or config.get("user")
    app_pass = config.get("api_token") or config.get("app_password")
    if not user or not app_pass:
        return {"success": False, "message": "Need username + api_token", "http_status": None, "handler": "bitbucket_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    raw = f"{user}:{app_pass}".encode()
    headers = {"Authorization": "Basic " + base64.b64encode(raw).decode()}
    resp = await client.get("https://api.bitbucket.org/2.0/user", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "Bitbucket OK" if ok else f"Bitbucket {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "bitbucket_api",
    }


async def _linear_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    token = config.get("api_token") or config.get("token")
    if not token:
        return {"success": False, "message": "Missing api_token", "http_status": None, "handler": "linear_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"Authorization": token, "Content-Type": "application/json"}
    body = {"query": "{ viewer { id } }"}
    resp = await client.post("https://api.linear.app/graphql", json=body, headers=headers)
    ok = resp.status_code == 200 and b"errors" not in (resp.body or b"").lower()[:200]
    return {
        "success": ok,
        "message": "Linear GraphQL OK" if ok else f"Linear {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "linear_api",
    }


async def _notion_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    token = config.get("api_token") or config.get("token") or config.get("integration_secret")
    if not token:
        return {"success": False, "message": "Missing api_token", "http_status": None, "handler": "notion_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {
        "Authorization": f"Bearer {token}",
        "Notion-Version": config.get("notion_version") or "2022-06-28",
    }
    resp = await client.get("https://api.notion.com/v1/users/me", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "Notion OK" if ok else f"Notion {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "notion_api",
    }


async def _zendesk_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    sub = config.get("subdomain") or config.get("zendesk_subdomain")
    user = config.get("email") or config.get("username")
    token = config.get("api_token") or config.get("token")
    if not sub or not user or not token:
        return {"success": False, "message": "Need subdomain, email, api_token", "http_status": None, "handler": "zendesk_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    raw = f"{user}/token:{token}".encode()
    headers = {"Authorization": "Basic " + base64.b64encode(raw).decode()}
    url = f"https://{sub}.zendesk.com/api/v2/users/me.json"
    resp = await client.get(url, headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "Zendesk OK" if ok else f"Zendesk {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "zendesk_api",
    }


async def _pagerduty_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    token = config.get("api_token") or config.get("token")
    if not token:
        return {"success": False, "message": "Missing api_token", "http_status": None, "handler": "pagerduty_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"Authorization": f"Token token={token}", "Accept": "application/json"}
    resp = await client.get("https://api.pagerduty.com/users", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "PagerDuty OK" if ok else f"PagerDuty {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "pagerduty_api",
    }


async def _datadog_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    key = config.get("api_key") or config.get("apiKey")
    app_key = config.get("application_key") or config.get("app_key")
    if not key or not app_key:
        return {"success": False, "message": "Need api_key + application_key", "http_status": None, "handler": "datadog_api"}
    site = str(config.get("site") or "datadoghq.com").lower()
    if "datadoghq.eu" in site or site.startswith("eu"):
        base = "https://api.datadoghq.eu"
    else:
        base = "https://api.datadoghq.com"
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"DD-API-KEY": key, "DD-APPLICATION-KEY": app_key}
    resp = await client.get(f"{base}/api/v1/validate", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "Datadog validate OK" if ok else f"Datadog {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "datadog_api",
    }


async def _stripe_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    key = config.get("secret_key") or config.get("api_key") or config.get("stripe_secret")
    if not key or not key.startswith("sk_"):
        return {"success": False, "message": "Need sk_ secret in secret_key", "http_status": None, "handler": "stripe_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"Authorization": f"Bearer {key}"}
    resp = await client.get("https://api.stripe.com/v1/balance", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "Stripe balance OK" if ok else f"Stripe {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "stripe_api",
    }


async def _twilio_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    sid = config.get("account_sid") or config.get("sid")
    secret = config.get("auth_token") or config.get("token")
    if not sid or not secret:
        return {"success": False, "message": "Need account_sid + auth_token", "http_status": None, "handler": "twilio_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    raw = f"{sid}:{secret}".encode()
    headers = {"Authorization": "Basic " + base64.b64encode(raw).decode()}
    resp = await client.get(f"https://api.twilio.com/2010-04-01/Accounts/{sid}.json", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "Twilio OK" if ok else f"Twilio {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "twilio_api",
    }


async def _sendgrid_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    key = config.get("api_key") or config.get("token")
    if not key:
        return {"success": False, "message": "Missing api_key", "http_status": None, "handler": "sendgrid_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"Authorization": f"Bearer {key}"}
    resp = await client.get("https://api.sendgrid.com/v3/user/profile", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "SendGrid OK" if ok else f"SendGrid {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "sendgrid_api",
    }


async def _cloudflare_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    token = config.get("api_token") or config.get("token")
    if not token:
        return {"success": False, "message": "Missing api_token", "http_status": None, "handler": "cloudflare_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    resp = await client.get("https://api.cloudflare.com/client/v4/user/tokens/verify", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "Cloudflare token OK" if ok else f"Cloudflare {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "cloudflare_api",
    }


async def _docker_hub_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    user = config.get("username")
    token = config.get("token") or config.get("api_token")
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    if token and not user:
        headers = {"Authorization": f"JWT {token}"}
        resp = await client.get("https://hub.docker.com/v2/user/", headers=headers)
    elif user and token:
        raw = f"{user}:{token}".encode()
        headers = {"Authorization": "Basic " + base64.b64encode(raw).decode()}
        resp = await client.get("https://hub.docker.com/v2/user/", headers=headers)
    else:
        return {"success": False, "message": "Need username+token or JWT", "http_status": None, "handler": "docker_hub_api"}
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "Docker Hub OK" if ok else f"Docker Hub {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "docker_hub_api",
    }


async def _npm_api(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    token = config.get("token") or config.get("npm_token")
    if not token:
        return {"success": False, "message": "Missing npm token", "http_status": None, "handler": "npm_api"}
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"Authorization": f"Bearer {token}"}
    resp = await client.get("https://registry.npmjs.org/-/whoami", headers=headers)
    ok = resp.status_code == 200
    return {
        "success": ok,
        "message": "npm whoami OK" if ok else f"npm {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "npm_api",
    }


async def _generic_bearer_get(_itype: str, config: Dict[str, Any]) -> Dict[str, Any]:
    token = config.get("api_token") or config.get("token") or config.get("access_token")
    base = (config.get("base_url") or config.get("url") or "").rstrip("/")
    path = config.get("path") or "/"
    if not token or not base:
        return {
            "success": False,
            "message": "generic_bearer_get needs base_url + api_token",
            "http_status": None,
            "handler": "generic_bearer_get",
        }
    url = base + (path if path.startswith("/") else f"/{path}")
    client = HTTPClient(config={"timeout": 15, "max_retries": 1})
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    resp = await client.get(url, headers=headers)
    ok = resp.status_code < 400
    return {
        "success": ok,
        "message": f"Bearer GET {resp.status_code}",
        "http_status": resp.status_code,
        "response_saved": _snippet(resp.body),
        "handler": "generic_bearer_get",
    }


_HANDLERS: Dict[str, Callable[..., Any]] = {
    "jira": _jira,
    "slack_webhook": _slack_webhook,
    "teams_webhook": _teams_webhook,
    "discord_webhook": _discord_webhook,
    "smtp": _smtp,
    "generic_http": _generic_http,
    "github_api": _github_api,
    "gitlab_api": _gitlab_api,
    "bitbucket_api": _bitbucket_api,
    "linear_api": _linear_api,
    "notion_api": _notion_api,
    "zendesk_api": _zendesk_api,
    "pagerduty_api": _pagerduty_api,
    "datadog_api": _datadog_api,
    "stripe_api": _stripe_api,
    "twilio_api": _twilio_api,
    "sendgrid_api": _sendgrid_api,
    "cloudflare_api": _cloudflare_api,
    "docker_hub_api": _docker_hub_api,
    "npm_api": _npm_api,
    "generic_bearer_get": _generic_bearer_get,
}


def summarize_for_audit(result: Dict[str, Any]) -> tuple[str, Dict[str, Any]]:
    safe = {
        "success": result.get("success"),
        "http_status": result.get("http_status"),
        "message": result.get("message"),
        "handler": result.get("handler"),
    }
    if result.get("response_saved"):
        safe["response_saved"] = result.get("response_saved")
    return str(result.get("message") or ""), safe
