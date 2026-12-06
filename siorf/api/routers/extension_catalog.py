"""Read-only catalog of the local plugin directory. Never imports or executes plugin files.

Installation stays on the admin-only ``POST /api/v1/extensions/install`` route.
"""
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.api.routers import extensions as extensions_router_module
from siorf.extensions.marketplace import ExtensionMarketplace

router = APIRouter(prefix="/api/v1/extension-catalog", tags=["extensions"])
READ = Depends(require_permission(Permission.SCANS_READ))


def _manager() -> Any:
    manager = extensions_router_module._plugin_manager
    if not manager:
        raise HTTPException(status_code=503, detail="Plugin manager not available")
    return manager


def _catalog(manager: Any) -> ExtensionMarketplace:
    return ExtensionMarketplace(manager.loader.plugin_directory, manager.loader.sha256_allowlist)


# Plain (non-async) handlers: FastAPI runs the file reads and parsing in its thread pool.
@router.get("")
def list_catalog(current_user: Dict = READ) -> Dict[str, Any]:
    manager = _manager()
    data = _catalog(manager).catalog()
    loaded = {p.get("name"): p.get("version") for p in manager.list_plugins()}
    for entry in data["entries"]:
        entry["loaded_version"] = loaded.get(entry["name"])
    return data


@router.get("/resolve")
def resolve_dependencies(
    file: str = Query(..., min_length=1, max_length=500, description="A file as listed by the catalog"),
    current_user: Dict = READ,
) -> Dict[str, Any]:
    try:
        return _catalog(_manager()).resolve(file)
    except KeyError:
        raise HTTPException(status_code=404, detail="No such file in the catalog") from None
