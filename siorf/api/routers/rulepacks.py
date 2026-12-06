"""Rulepack API.

Exposes the local YAML rulepack manager used by active scans. Sync only updates
local templates; it does not execute public exploit code.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.config import get_config
from siorf.utils.logger import Logger
from siorf.yaml_interpreter import RulePackManager, TestLoader, YAMLParser

router = APIRouter(prefix="/api/v1/rulepacks", tags=["rulepacks"])
logger = Logger.get_logger(__name__)


class RulePackSyncRequest(BaseModel):
    git_urls: list[str] = Field(default_factory=list)
    force_enabled: bool = True


def _rulepack_config(overrides: Dict[str, Any] | None = None) -> Dict[str, Any]:
    base = dict(get_config().get("rulepacks", {}) or {})
    if overrides:
        base.update({key: value for key, value in overrides.items() if value not in (None, [], {})})
    return base


def _status_from_manager(manager: RulePackManager) -> Dict[str, Any]:
    manifest: Dict[str, Any] = {}
    if manager.manifest_path.exists():
        try:
            manifest = json.loads(manager.manifest_path.read_text(encoding="utf-8"))
        except Exception:
            manifest = {"error": "manifest unreadable"}
    active_templates = 0
    if manager.active_dir.exists():
        active_templates = len(list(manager.active_dir.rglob("*.yaml"))) + len(list(manager.active_dir.rglob("*.yml")))
    return {
        "enabled": manager.enabled(),
        "auto_sync": manager.auto_sync_enabled(),
        "git_urls": manager.configured_git_urls(),
        "root_dir": str(manager.root_dir),
        "active_dir": str(manager.active_dir),
        "manifest_path": str(manager.manifest_path),
        "active_templates": active_templates,
        "latest_sync": manifest,
    }


@router.get("/status")
async def get_rulepack_status(
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    try:
        manager = RulePackManager(config=_rulepack_config())
        return _status_from_manager(manager)
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Rulepack status failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to load rulepack status")


@router.post("/sync")
async def sync_rulepacks(
    body: RulePackSyncRequest = Body(default_factory=RulePackSyncRequest),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_SYNC)),
):
    try:
        config = _rulepack_config({
            "sync_enabled": True if body.force_enabled else None,
            "git_urls": body.git_urls,
        })
        result = await RulePackManager(config=config).sync()
        return result
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Rulepack sync failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to sync rulepacks")


def _template_id(path: Path) -> str:
    """Stable, path-derived id used to look a template back up later."""
    return str(path).replace("\\", "/")


@router.get("/templates")
async def list_rulepack_templates(
    family: str | None = Query(None, description="Filter to a family folder name, e.g. cve-verification"),
    limit: int = Query(200, ge=1, le=2000),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    """
    List discoverable YAML templates (built-in tests_yaml/ plus any synced
    rulepack templates under storage/rulepacks/active). Only reads file
    paths + a cheap top-level parse per file - never executes a template.
    """
    try:
        loader = TestLoader(config=_rulepack_config())
        paths = loader.discover()
        if family:
            paths = [p for p in paths if family in p.parts]
        paths = paths[:limit]

        parser = YAMLParser()
        templates: List[Dict[str, Any]] = []
        for path in paths:
            try:
                parsed = parser.parse(path)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"Skipping unparsable template {path}: {exc}")
                continue
            test = parsed.get("test", {}) or {}
            templates.append({
                "id": _template_id(path),
                "test_id": test.get("id"),
                "name": test.get("name"),
                "description": test.get("description"),
                "family": test.get("family"),
                "subtype": test.get("subtype"),
                "priority": test.get("priority"),
                "tags": test.get("tags", []),
                "path": _template_id(path),
            })
        return {"count": len(templates), "templates": templates}
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Rulepack template listing failed: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list rulepack templates")


@router.get("/templates/content")
async def get_rulepack_template_content(
    id: str = Query(..., description="Template id/path returned by GET /rulepacks/templates"),
    current_user: Dict[str, Any] = Depends(require_permission(Permission.EXPLOITDB_READ)),
):
    """Return the full parsed YAML for one template, re-validating it is still a discoverable path."""
    try:
        loader = TestLoader(config=_rulepack_config())
        paths = loader.discover()
        match = next((p for p in paths if _template_id(p) == id), None)
        if match is None:
            raise HTTPException(status_code=404, detail="Template not found among discoverable rulepacks")
        return {"id": id, "content": match.read_text(encoding="utf-8", errors="ignore")}
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.error(f"Rulepack template read failed for {id}: {exc}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to read rulepack template")
