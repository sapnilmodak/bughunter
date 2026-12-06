"""
Integrations Router - External integrations endpoints

Handles integration with external services like JIRA, Slack, etc.
"""

from typing import Optional, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends, Body, Header, Request
from pydantic import BaseModel, Field
import time
import uuid
import json

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission, enforce_workspace
from siorf.integrations.sync import (
    inbound_ready as _inbound_ready,
    inbound_warnings as _inbound_warnings,
    new_webhook_secret as _new_webhook_secret,
    preserve_secrets as _preserve_secrets,
    dump_config as _dump_config,
    load_config as _load_config,
    mask_secrets as _mask_secrets,
    redact_text as _redact_text,
)
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/integrations", tags=["integrations"])
logger = Logger.get_logger(__name__)

# Workspace (tenant) scope, required on every endpoint that reads or writes an
# `integrations` row: this module used to have no tenant column at all (see
# docs/phase6/PHASE_6_LEGACY_INTEGRATION_SECURITY_FIX.md), which let any
# authenticated user on the instance list, use or update anyone else's configured
# credentials. Mirrors siorf/api/routers/campaigns.py's WS/_scope convention.
WS = Query(..., min_length=1, max_length=128, description="Workspace (tenant) scope; membership is enforced")


async def _scope(current_user: Dict[str, Any], workspace_id: str, db: Any) -> str:
    ws = await enforce_workspace(current_user, workspace_id, db)
    if not ws:
        raise HTTPException(status_code=422, detail="workspace_id is required")
    return ws


def _ws_filter(current_user: Dict[str, Any], ws: str) -> "tuple[str, tuple]":
    """SQL WHERE fragment (and its params) scoping a query to workspace `ws`.

    Rows created before migration 051 added `workspace_id` have it NULL - there is
    no correct workspace to backfill them with (see that migration's docstring), so
    they stay unscoped. A platform admin can still reach them (under any workspace
    they query as, same as any other admin override in this router); anyone else
    can only see rows that belong to their own workspace.
    """
    if str(current_user.get("role", "")).lower() == "admin":
        return "(workspace_id = ? OR workspace_id IS NULL)", (ws,)
    return "workspace_id = ?", (ws,)


class IntegrationCreate(BaseModel):
    name: str = Field(..., description="Integration name")
    type: str = Field(..., description="Integration type (jira, slack, etc.)")
    config: Dict[str, Any] = Field(..., description="Integration configuration")
    enabled: bool = Field(default=True, description="Whether integration is enabled")


class IntegrationUpdate(BaseModel):
    name: Optional[str] = None
    config: Optional[Dict[str, Any]] = None
    enabled: Optional[bool] = None


def _row_get(row: Any, key: str, default=None):
    try:
        if hasattr(row, "get"):
            return row.get(key, default)
        if key in row.keys():
            return row[key]
    except Exception:
        pass
    return default


# ============================================================================
# Integration Management
# ============================================================================

@router.get("/connectors/catalog")
async def connectors_catalog(
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ))
) -> Dict[str, Any]:
    """Integration type slugs and probe handlers (for UI / docs)."""
    from siorf.integrations.connectors_registry import list_connectors

    rows = list_connectors()
    return {"count": len(rows), "connectors": rows}


@router.get("")
async def list_integrations(
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ))
) -> Dict[str, Any]:
    """List integrations belonging to the caller's workspace."""
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)
        clause, params = _ws_filter(current_user, ws)

        rows = await db.fetchall(
            f"SELECT * FROM integrations WHERE {clause} ORDER BY created_at DESC",
            params,
        )

        integrations = []
        for row in rows or []:
            try:
                cfg = _load_config(row["config"])
            except (ValueError, TypeError):
                cfg = {}
            integrations.append({
                "integration_id": row["integration_id"],
                "name": row["name"],
                "type": row["type"],
                "enabled": row["enabled"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                # Boolean only; the secret itself is never returned by the list endpoint.
                "inbound_ready": _inbound_ready(row["type"], cfg),
            })

        return {"integrations": integrations, "count": len(integrations)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list integrations: {e}", exc_info=True)
        return {"integrations": [], "count": 0}


@router.post("")
async def create_integration(
    integration: IntegrationCreate,
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
) -> Dict[str, Any]:
    """Create a new integration, owned by the caller's workspace."""
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)

        integration_id = str(uuid.uuid4())
        config = _preserve_secrets(integration.config, {})             # a literal mask is never stored as a secret
        generated_secret = None
        # Jira's inbound secret is ours to mint, so create it up front instead of
        # leaving the webhook closed. (Slack's comes from Slack and can't be generated.)
        if integration.type == "jira" and not config.get("webhook_secret"):
            generated_secret = config["webhook_secret"] = _new_webhook_secret()

        await db.execute(
            """
            INSERT INTO integrations (
                integration_id, name, type, config, enabled, created_at, updated_at, workspace_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                integration_id,
                integration.name,
                integration.type,
                _dump_config(config),
                integration.enabled,
                time.time(),
                time.time(),
                ws,
            ),
        )

        return {
            "status": "success",
            "integration_id": integration_id,
            "integration": {
                "integration_id": integration_id,
                "name": integration.name,
                "type": integration.type,
                "enabled": integration.enabled,
                "inbound_ready": _inbound_ready(integration.type, config),
            },
            # Shown once, here only. Put it in Jira as the X-Anaveshak-Webhook-Secret header
            # (or ?secret= if Jira can't send headers).
            "generated_webhook_secret": generated_secret,
            "warnings": _inbound_warnings(integration.type, config),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create integration: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/links")
async def list_integration_links(
    workspace_id: str = WS,
    provider: Optional[str] = Query(None),
    finding_fingerprint: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ)),
) -> Dict[str, Any]:
    """List persisted external ticket/thread links, scoped to the caller's workspace.

    `integration_links` carries no workspace_id of its own (no schema change needed):
    every link row stores the `integration_id` of the integration that created it, and
    `integrations.workspace_id` (migration 051) already scopes that. A link whose
    integration_id points at a not-yet-scoped legacy integration (workspace_id IS NULL)
    is admin-only, same rule as everywhere else in this router.
    """
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)
        is_admin = str(current_user.get("role", "")).lower() == "admin"
        clauses = ["(i.workspace_id = ? OR i.workspace_id IS NULL)" if is_admin else "i.workspace_id = ?"]
        params: list = [ws]
        if provider:
            clauses.append("l.provider = ?")
            params.append(provider)
        if finding_fingerprint:
            clauses.append("l.finding_fingerprint = ?")
            params.append(finding_fingerprint)
        where = " WHERE " + " AND ".join(clauses)
        params.append(limit)
        rows = await db.fetchall(
            f"""
            SELECT l.* FROM integration_links l
            JOIN integrations i ON i.integration_id = l.integration_id
            {where}
            ORDER BY l.updated_at DESC
            LIMIT ?
            """,
            tuple(params),
        )
        links = []
        for row in rows or []:
            links.append({
                "link_id": row["link_id"],
                "integration_id": _row_get(row, "integration_id"),
                "provider": row["provider"],
                "finding_fingerprint": _row_get(row, "finding_fingerprint"),
                "scan_id": _row_get(row, "scan_id"),
                "finding_index": _row_get(row, "finding_index"),
                "external_id": row["external_id"],
                "external_url": _row_get(row, "external_url"),
                "external_status": _row_get(row, "external_status"),
                "sync_direction": _row_get(row, "sync_direction"),
                "last_synced_at": _row_get(row, "last_synced_at"),
                "created_at": _row_get(row, "created_at"),
                "updated_at": _row_get(row, "updated_at"),
            })
        return {"links": links, "count": len(links)}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to list integration links: {e}", exc_info=True)
        return {"links": [], "count": 0}


@router.post("/webhooks/jira")
async def jira_inbound_webhook(
    payload: Dict[str, Any] = Body(...),
    secret: Optional[str] = Query(None),
    workspace_id: Optional[str] = Query(None, description="Optional: narrows the candidate search to one workspace's Jira integration. Omit it and the shared secret alone still identifies the row (each workspace's secret is distinct)."),
    x_anaveshak_webhook_secret: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Inbound Jira webhook: map issue status changes onto linked findings.

    Authenticated by the integration's ``webhook_secret`` (required; fails closed).
    Prefer the ``X-Anaveshak-Webhook-Secret`` header; the ``?secret=`` query form is
    kept for Jira Cloud setups that cannot send custom headers, but secrets in URLs
    can leak into proxy/access logs.

    There is no authenticated caller on an inbound webhook, so there is no
    "caller's workspace" to enforce membership against. Every workspace can have its
    own enabled Jira integration (and therefore its own webhook secret); this
    iterates the enabled Jira integrations - narrowed to `workspace_id` when the
    webhook URL was configured with one - and accepts the first whose secret matches
    (a constant-time compare per candidate), rather than assuming there is only one
    Jira integration on the whole instance.
    """
    secret = x_anaveshak_webhook_secret or secret
    from siorf.storage.database_factory import create_database
    from siorf.integrations.sync import (
        verify_jira_webhook_secret,
        map_jira_status_to_lifecycle,
        upsert_integration_link,
        find_integration_link,
        normalize_jira_config,
    )

    db = create_database()
    if workspace_id:
        candidates = await db.fetchall(
            "SELECT * FROM integrations WHERE type = 'jira' AND enabled = 1 AND workspace_id = ?", (workspace_id,)
        )
    else:
        candidates = await db.fetchall("SELECT * FROM integrations WHERE type = 'jira' AND enabled = 1")

    row = None
    jira_base = ""
    for candidate in candidates or []:
        cfg = _load_config(candidate["config"])
        configured_secret = str(cfg.get("webhook_secret") or "")
        if verify_jira_webhook_secret(configured_secret, secret):
            row = candidate
            jira_base = normalize_jira_config(cfg).get("jira_url") or ""
            break

    if row is None:
        raise HTTPException(status_code=401, detail="Invalid Jira webhook secret")
    integration_id = row["integration_id"]

    issue = payload.get("issue") or {}
    fields = issue.get("fields") or {}
    issue_key = issue.get("key") or payload.get("issue_key")
    status_name = ((fields.get("status") or {}).get("name")) or payload.get("status")
    if not issue_key:
        raise HTTPException(status_code=400, detail="Missing issue key")

    lifecycle = map_jira_status_to_lifecycle(str(status_name or ""))
    link = await find_integration_link(
        db, provider="jira", external_id=issue_key, integration_id=integration_id
    )
    external_url = f"{jira_base.rstrip('/')}/browse/{issue_key}" if jira_base else None
    await upsert_integration_link(
        db,
        provider="jira",
        external_id=issue_key,
        integration_id=integration_id,
        finding_fingerprint=_row_get(link, "finding_fingerprint") if link else None,
        scan_id=_row_get(link, "scan_id") if link else None,
        finding_index=_row_get(link, "finding_index") if link else None,
        external_url=external_url,
        external_status=status_name,
        sync_direction="inbound",
        metadata={"webhook_event": payload.get("webhookEvent"), "suggested_lifecycle": lifecycle},
    )

    return {
        "status": "ok",
        "issue_key": issue_key,
        "external_status": status_name,
        "suggested_lifecycle": lifecycle,
        "link_updated": True,
    }


@router.post("/webhooks/slack")
async def slack_inbound_webhook(
    request: Request,
    workspace_id: Optional[str] = Query(None, description="Optional: narrows the candidate search to one workspace's Slack integration."),
    x_slack_request_timestamp: Optional[str] = Header(None),
    x_slack_signature: Optional[str] = Header(None),
):
    """Slack Events API: url_verification + inbound thread status hints.

    Every request (including url_verification) must carry a valid Slack HMAC
    signature computed with the integration's ``signing_secret``. Fails closed when
    no signing secret is configured.

    As with the Jira webhook above, there is no authenticated caller here: each
    workspace can have its own enabled Slack integration (its own signing secret), so
    this checks every enabled Slack integration's signature - narrowed to
    `workspace_id` when supplied - instead of assuming a single instance-wide one.
    """
    from siorf.storage.database_factory import create_database
    from siorf.integrations.sync import normalize_slack_config, upsert_integration_link, verify_slack_inbound

    raw = await request.body()
    try:
        request_body = json.loads(raw.decode("utf-8")) if raw else {}
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON body")
    if not isinstance(request_body, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    db = create_database()
    if workspace_id:
        candidates = await db.fetchall(
            "SELECT * FROM integrations WHERE type = 'slack' AND enabled = 1 AND workspace_id = ?", (workspace_id,)
        )
    else:
        candidates = await db.fetchall("SELECT * FROM integrations WHERE type = 'slack' AND enabled = 1")
    if not candidates:
        raise HTTPException(status_code=404, detail="Slack integration not configured")

    legacy = request_body.get("anaveshak_webhook_token") or request_body.get("token")
    row, cfg = None, None
    for candidate in candidates:
        candidate_cfg = normalize_slack_config(_load_config(candidate["config"]))
        if verify_slack_inbound(candidate_cfg.get("signing_secret") or "", x_slack_request_timestamp, raw, x_slack_signature, legacy):
            row, cfg = candidate, candidate_cfg
            break
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid or missing Slack signature")

    if request_body.get("type") == "url_verification":
        return {"challenge": request_body.get("challenge")}

    event = request_body.get("event") or {}
    thread_ts = event.get("thread_ts") or event.get("ts")
    text = (event.get("text") or "").lower()
    external_status = None
    if "fixed" in text or "resolved" in text:
        external_status = "fixed"
    elif "false positive" in text or "fp" in text:
        external_status = "false-positive"
    elif "accepted" in text:
        external_status = "accepted-risk"

    if thread_ts:
        await upsert_integration_link(
            db,
            provider="slack",
            external_id=thread_ts,
            integration_id=row["integration_id"],
            external_status=external_status,
            sync_direction="inbound",
            metadata={"event_type": event.get("type"), "user": event.get("user")},
        )

    return {"status": "ok", "external_status": external_status}


@router.get("/{integration_id}")
async def get_integration(
    integration_id: str,
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ))
) -> Dict[str, Any]:
    """Get integration by ID, scoped to the caller's workspace."""
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)
        clause, params = _ws_filter(current_user, ws)

        row = await db.fetchone(
            f"SELECT * FROM integrations WHERE integration_id = ? AND {clause}",
            (integration_id, *params),
        )

        if not row:
            raise HTTPException(status_code=404, detail="Integration not found")

        return {
            "integration_id": row["integration_id"],
            "name": row["name"],
            "type": row["type"],
            # secrets never leave the server: values under secret keys are masked; sending the mask back on update keeps the stored value
            "config": _mask_secrets(_load_config(row["config"])),
            "enabled": row["enabled"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get integration: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/{integration_id}")
async def update_integration(
    integration_id: str,
    integration: IntegrationUpdate,
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
) -> Dict[str, Any]:
    """Update integration, scoped to the caller's workspace."""
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)
        clause, params = _ws_filter(current_user, ws)

        existing = await db.fetchone(
            f"SELECT * FROM integrations WHERE integration_id = ? AND {clause}",
            (integration_id, *params),
        )

        if not existing:
            raise HTTPException(status_code=404, detail="Integration not found")

        name = integration.name if integration.name is not None else existing["name"]
        try:
            old_cfg = _load_config(existing["config"])
        except (ValueError, TypeError):
            old_cfg = {}
        # Blank, missing or masked secret fields keep their stored value (clients never receive them).
        new_cfg = _preserve_secrets(integration.config, old_cfg) if integration.config is not None else old_cfg
        config = _dump_config(new_cfg)
        enabled = integration.enabled if integration.enabled is not None else existing["enabled"]

        # `existing` was already fetched under the admin-aware scope above, and
        # integration_id is the primary key, so the write itself only needs to
        # target that row - it never reassigns workspace_id.
        await db.execute(
            """
            UPDATE integrations
            SET name = ?, config = ?, enabled = ?, updated_at = ?
            WHERE integration_id = ?
            """,
            (name, config, enabled, time.time(), integration_id),
        )

        return {
            "status": "success",
            "integration_id": integration_id,
            "message": "Integration updated",
            "inbound_ready": _inbound_ready(existing["type"], new_cfg),
            "warnings": _inbound_warnings(existing["type"], new_cfg),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update integration: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{integration_id}/webhook-secret/rotate")
async def rotate_webhook_secret(
    integration_id: str,
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
) -> Dict[str, Any]:
    """Generate (or replace) the inbound webhook secret for a Jira integration.

    Use this to enable inbound sync on integrations created before secrets were
    mandatory. The new secret is returned once; the previous one stops working at once.
    Slack is not supported: its signing secret is issued by Slack, not by us.
    """
    from siorf.storage.database_factory import create_database
    db = create_database()
    ws = await _scope(current_user, workspace_id, db)
    clause, params = _ws_filter(current_user, ws)
    row = await db.fetchone(f"SELECT * FROM integrations WHERE integration_id = ? AND {clause}", (integration_id, *params))
    if not row:
        raise HTTPException(status_code=404, detail="Integration not found")
    if row["type"] != "jira":
        raise HTTPException(
            status_code=400,
            detail="Only Jira integrations have a server-generated webhook secret. "
                   "For Slack, save the Signing Secret from your Slack app instead.",
        )
    try:
        cfg = _load_config(row["config"])
    except (ValueError, TypeError):
        cfg = {}
    secret_value = _new_webhook_secret()
    cfg["webhook_secret"] = secret_value
    await db.execute(
        "UPDATE integrations SET config = ?, updated_at = ? WHERE integration_id = ?",
        (_dump_config(cfg), time.time(), integration_id),
    )
    logger.info(f"Jira webhook secret rotated for integration {integration_id} by {current_user.get('user_id')}")
    return {
        "integration_id": integration_id,
        "webhook_secret": secret_value,
        "usage": "Send as header 'X-Anaveshak-Webhook-Secret', or append ?secret=<value> to the webhook URL.",
    }


@router.delete("/{integration_id}")
async def delete_integration(
    integration_id: str,
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
) -> Dict[str, Any]:
    """Delete integration, scoped to the caller's workspace."""
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)
        clause, params = _ws_filter(current_user, ws)

        await db.execute(
            f"DELETE FROM integrations WHERE integration_id = ? AND {clause}",
            (integration_id, *params),
        )

        return {
            "status": "success",
            "message": f"Integration {integration_id} deleted",
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete integration: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{integration_id}/test")
async def test_integration(
    integration_id: str,
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ))
) -> Dict[str, Any]:
    """Test integration connection, scoped to the caller's workspace."""
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)
        clause, params = _ws_filter(current_user, ws)

        row = await db.fetchone(
            f"SELECT * FROM integrations WHERE integration_id = ? AND {clause}",
            (integration_id, *params),
        )

        if not row:
            raise HTTPException(status_code=404, detail="Integration not found")

        integration_type = row["type"]
        config = _load_config(row["config"])

        from siorf.integrations.connector_executor import test_integration_connection

        probe = await test_integration_connection(integration_type, config)
        ok = bool(probe.get("success"))
        msg = _redact_text(str(probe.get("message") or (
            "Connection test successful" if ok else "Connection test failed"
        )), config)
        # The probed external endpoint's response body can echo back request
        # headers/params (some webhook test endpoints do this), so it is scrubbed
        # with the same secret-aware redaction as the message before it leaves the
        # server - not just before it's logged below.
        response_saved = _redact_text(str(probe.get("response_saved") or ""), config) or None
        try:
            await db.execute(
                """
                INSERT INTO integration_logs (log_id, integration_id, level, message, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    integration_id,
                    "info" if ok else "warning",
                    msg[:2000],
                    time.time(),
                ),
            )
        except Exception as log_exc:  # noqa: BLE001
            logger.warning("integration_logs insert failed: %s", log_exc)
        return {
            "success": ok,
            "status": "success" if ok else "failed",
            "message": msg,
            "http_status": probe.get("http_status"),
            "response_saved": response_saved,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to test integration: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{integration_id}/logs")
async def get_integration_logs(
    integration_id: str,
    workspace_id: str = WS,
    limit: int = Query(100, ge=1, le=1000),
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_READ))
) -> Dict[str, Any]:
    """Get integration logs. integration_logs itself carries no workspace column,
    so ownership is checked via the parent integrations row before any log is
    returned (same defense the delete/update endpoints apply)."""
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)
        clause, params = _ws_filter(current_user, ws)
        owner = await db.fetchone(
            f"SELECT 1 AS x FROM integrations WHERE integration_id = ? AND {clause}", (integration_id, *params)
        )
        if not owner:
            raise HTTPException(status_code=404, detail="Integration not found")

        rows = await db.fetchall(
            """
            SELECT * FROM integration_logs
            WHERE integration_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (integration_id, limit),
        )

        logs = []
        for row in rows or []:
            logs.append({
                "log_id": row["log_id"],
                "level": row["level"],
                "message": row["message"],
                "created_at": row["created_at"],
            })

        return {
            "integration_id": integration_id,
            "logs": logs,
            "count": len(logs),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get integration logs: {e}", exc_info=True)
        return {"integration_id": integration_id, "logs": [], "count": 0}


# ============================================================================
# JIRA Integration
# ============================================================================

@router.post("/jira/create-issue")
async def create_jira_issue(
    scan_id: Optional[str] = Body(None),
    finding_index: Optional[int] = Body(None),
    finding_id: Optional[str] = Body(None),
    issue_data: Dict[str, Any] = Body(default_factory=dict),
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_UPDATE))
) -> Dict[str, Any]:
    """Create a real JIRA issue from a finding via the integration configured for
    the caller's workspace."""
    try:
        from siorf.storage.database_factory import create_database
        from siorf.integrations.jira import JIRAIntegration
        from siorf.integrations.sync import (
            normalize_jira_config,
            finding_fingerprint,
            upsert_integration_link,
        )

        db = create_database()
        ws = await _scope(current_user, workspace_id, db)

        row = await db.fetchone(
            "SELECT * FROM integrations WHERE type = 'jira' AND enabled = 1 AND workspace_id = ? LIMIT 1", (ws,)
        )
        if not row:
            raise HTTPException(status_code=404, detail="JIRA integration not found or disabled")

        raw_config = _load_config(row["config"])
        jira_config = normalize_jira_config(raw_config)
        jira = JIRAIntegration(config=jira_config)
        if not jira.enabled:
            raise HTTPException(
                status_code=400,
                detail="JIRA integration config incomplete (url, username, api_token, project_key required)",
            )

        finding: Dict[str, Any] = dict(issue_data.get("finding") or {})
        if not finding:
            finding = {
                "vulnerability": issue_data.get("summary") or issue_data.get("title") or "Security finding",
                "endpoint": issue_data.get("endpoint") or "n/a",
                "severity": issue_data.get("severity") or "medium",
                "description": issue_data.get("description") or "",
            }

        if finding_id:
            fid = finding_id
        elif scan_id is not None and finding_index is not None:
            fid = f"{scan_id}:{finding_index}"
        else:
            fid = str(uuid.uuid4())

        ticket = await jira.create_ticket_from_finding(
            finding=finding,
            finding_id=fid,
            scan_id=scan_id or "unknown",
            issue_type=issue_data.get("issue_type") or "Bug",
        )
        if not ticket or not ticket.get("ticket_key"):
            raise HTTPException(status_code=502, detail="JIRA API did not create an issue")

        fp = finding_fingerprint(finding, scan_id=scan_id, finding_index=finding_index)
        link_id = await upsert_integration_link(
            db,
            provider="jira",
            external_id=ticket["ticket_key"],
            integration_id=row["integration_id"],
            finding_fingerprint=fp,
            scan_id=scan_id,
            finding_index=finding_index,
            external_url=ticket.get("ticket_url"),
            external_status="Open",
            sync_direction="outbound",
            metadata={"ticket_id": ticket.get("ticket_id")},
        )

        try:
            await db.execute(
                """
                INSERT INTO jira_issues (issue_key, issue_id, summary, status, scan_id, finding_id, created_at, workspace_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ticket["ticket_key"],
                    ticket.get("ticket_id"),
                    finding.get("vulnerability") or finding.get("type") or "Finding",
                    "Open",
                    scan_id,
                    fid,
                    time.time(),
                    ws,
                ),
            )
        except Exception as jira_row_exc:  # noqa: BLE001
            # Pre-migration-052 databases won't have the workspace_id column yet; fall back once so this
            # insert still succeeds (the row is then admin-only until the migration runs), instead of
            # silently dropping every new issue's cache row on an unmigrated instance.
            if "workspace_id" in str(jira_row_exc).lower():
                try:
                    await db.execute(
                        "INSERT INTO jira_issues (issue_key, issue_id, summary, status, scan_id, finding_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (ticket["ticket_key"], ticket.get("ticket_id"), finding.get("vulnerability") or finding.get("type") or "Finding", "Open", scan_id, fid, time.time()),
                    )
                except Exception as jira_row_exc2:  # noqa: BLE001
                    logger.warning("jira_issues insert skipped: %s", jira_row_exc2)
            else:
                logger.warning("jira_issues insert skipped: %s", jira_row_exc)

        return {
            "status": "success",
            "issue_key": ticket["ticket_key"],
            "issue_id": ticket.get("ticket_id"),
            "issue_url": ticket.get("ticket_url"),
            "link_id": link_id,
            "finding_fingerprint": fp,
            "message": "JIRA issue created",
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create JIRA issue: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/jira/issues")
async def list_jira_issues(
    workspace_id: str = WS,
    limit: int = Query(50, ge=1, le=100),
    current_user: Dict = Depends(require_permission(Permission.FINDINGS_READ))
) -> Dict[str, Any]:
    """List JIRA issues from local link/cache tables, scoped to the caller's workspace
    (migration 052 added jira_issues.workspace_id; a NULL row - created before that
    migration, or on a database it hasn't reached yet - is admin-only, same rule as
    the rest of this router)."""
    try:
        from siorf.storage.database_factory import create_database
        db = create_database()
        ws = await _scope(current_user, workspace_id, db)
        is_admin = str(current_user.get("role", "")).lower() == "admin"
        where = "WHERE (workspace_id = ? OR workspace_id IS NULL)" if is_admin else "WHERE workspace_id = ?"

        try:
            rows = await db.fetchall(f"SELECT * FROM jira_issues {where} ORDER BY created_at DESC LIMIT ?", (ws, limit))
        except Exception as col_exc:  # noqa: BLE001
            # Pre-migration-052 database: the column doesn't exist yet. Fail closed rather than falling
            # back to an unscoped SELECT * (which would reintroduce the cross-tenant leak this endpoint
            # exists to close) - an admin can still reach the legacy table directly if needed.
            if "workspace_id" in str(col_exc).lower() and not is_admin:
                return {"issues": [], "count": 0}
            rows = await db.fetchall("SELECT * FROM jira_issues ORDER BY created_at DESC LIMIT ?", (limit,))

        issues = []
        for row in rows or []:
            issues.append({
                "issue_key": row["issue_key"],
                "issue_id": _row_get(row, "issue_id"),
                "summary": _row_get(row, "summary"),
                "status": _row_get(row, "status"),
                "created_at": _row_get(row, "created_at"),
            })

        return {"issues": issues, "count": len(issues)}
    except Exception as e:
        logger.error(f"Failed to list JIRA issues: {e}", exc_info=True)
        return {"issues": [], "count": 0}


# ============================================================================
# Slack Integration
# ============================================================================

@router.post("/slack/send")
async def send_slack_notification(
    channel: Optional[str] = Body(None),
    message: str = Body(...),
    workspace_id: str = WS,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
) -> Dict[str, Any]:
    """Send Slack notification via the webhook configured for the caller's workspace."""
    try:
        from siorf.storage.database_factory import create_database
        from siorf.integrations.slack import SlackIntegration
        from siorf.integrations.sync import normalize_slack_config

        db = create_database()
        ws = await _scope(current_user, workspace_id, db)

        row = await db.fetchone(
            "SELECT * FROM integrations WHERE type = 'slack' AND enabled = 1 AND workspace_id = ? LIMIT 1", (ws,)
        )

        if not row:
            raise HTTPException(status_code=404, detail="Slack integration not found or disabled")

        config = _load_config(row["config"])
        slack_cfg = normalize_slack_config(config)
        if not slack_cfg["webhook_url"]:
            raise HTTPException(status_code=400, detail="Slack webhook_url not configured")

        slack = SlackIntegration(webhook_url=slack_cfg["webhook_url"], config=slack_cfg)
        ok = await slack.send_message(text=message, channel=channel or slack_cfg.get("channel"))
        if not ok:
            raise HTTPException(status_code=502, detail="Slack webhook rejected the message")

        return {
            "status": "success",
            "channel": channel or slack_cfg.get("channel"),
            "message": "Slack notification sent",
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to send Slack notification: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))
