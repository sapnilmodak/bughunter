"""
Extensions Router - Extensions API endpoints

Provides endpoints for managing extensions: install, enable, disable, config management.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Depends, Body, File, UploadFile
from pydantic import BaseModel, Field

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/extensions", tags=["extensions"])
logger = Logger.get_logger(__name__)

# Global plugin manager (will be injected)
_plugin_manager = None


def set_plugin_manager(plugin_manager):
    """Set plugin manager instance."""
    global _plugin_manager
    _plugin_manager = plugin_manager


# Models
class ExtensionConfig(BaseModel):
    """Extension configuration"""
    config: Dict[str, Any]


class ExtensionInstall(BaseModel):
    """Extension installation request"""
    plugin_path: Optional[str] = None
    module_name: Optional[str] = None


# Endpoints
@router.get("")
async def list_extensions(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
):
    """List all installed extensions."""
    if not _plugin_manager:
        raise HTTPException(status_code=503, detail="Plugin manager not available")
    
    try:
        plugins = _plugin_manager.list_plugins()
        return {"extensions": plugins, "count": len(plugins)}
    except Exception as e:
        logger.error(f"Failed to list extensions: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/install")
async def install_extension(
    install: ExtensionInstall,
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
):
    """Install a .py plugin that already sits in the server's plugin directory.

    Loading a plugin executes its code inside the API process, so this is
    admin-only and never accepts a module name or a path outside that directory.
    """
    if not _plugin_manager:
        raise HTTPException(status_code=503, detail="Plugin manager not available")

    if install.module_name or not install.plugin_path:
        raise HTTPException(
            status_code=400,
            detail="plugin_path (a .py file inside the plugin directory) is required; module_name is not accepted",
        )

    try:
        plugin_dir = _plugin_manager.loader.plugin_directory.resolve()
        target = (plugin_dir / install.plugin_path).resolve()
        if plugin_dir not in target.parents or target.suffix != ".py":
            raise HTTPException(status_code=400, detail="plugin_path must be a .py file inside the plugin directory")

        plugin = _plugin_manager.loader.load_plugin(str(target))

        if not plugin:
            raise HTTPException(status_code=404, detail="Plugin not found or failed to load")
        
        success = _plugin_manager.register_plugin(plugin)
        
        if not success:
            raise HTTPException(status_code=500, detail="Failed to register plugin")
        
        return {
            "extension_id": plugin.name,
            "name": plugin.name,
            "version": plugin.version,
            "message": "Extension installed successfully"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to install extension: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/{extension_id}")
async def uninstall_extension(
    extension_id: str,
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
):
    """Uninstall an extension. Admin-only, like install, enable, disable and config."""
    if not _plugin_manager:
        raise HTTPException(status_code=503, detail="Plugin manager not available")
    
    try:
        success = _plugin_manager.unregister_plugin(extension_id)
        
        if not success:
            raise HTTPException(status_code=404, detail="Extension not found")
        
        return {"message": f"Extension {extension_id} uninstalled successfully"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to uninstall extension: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{extension_id}/enable")
async def enable_extension(
    extension_id: str,
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
):
    """Enable an extension."""
    if not _plugin_manager:
        raise HTTPException(status_code=503, detail="Plugin manager not available")
    
    try:
        success = _plugin_manager.enable_plugin(extension_id)
        
        if not success:
            raise HTTPException(status_code=404, detail="Extension not found")
        
        return {"message": f"Extension {extension_id} enabled successfully"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to enable extension: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{extension_id}/disable")
async def disable_extension(
    extension_id: str,
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
):
    """Disable an extension."""
    if not _plugin_manager:
        raise HTTPException(status_code=503, detail="Plugin manager not available")
    
    try:
        success = _plugin_manager.disable_plugin(extension_id)
        
        if not success:
            raise HTTPException(status_code=404, detail="Extension not found")
        
        return {"message": f"Extension {extension_id} disabled successfully"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to disable extension: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{extension_id}/config")
async def get_extension_config(
    extension_id: str,
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
):
    """Get extension configuration."""
    if not _plugin_manager:
        raise HTTPException(status_code=503, detail="Plugin manager not available")
    
    try:
        plugin = _plugin_manager.get_plugin(extension_id)
        
        if not plugin:
            raise HTTPException(status_code=404, detail="Extension not found")
        
        return {"extension_id": extension_id, "config": plugin.config}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get extension config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/{extension_id}/config")
async def update_extension_config(
    extension_id: str,
    config: ExtensionConfig,
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
):
    """Update extension configuration."""
    if not _plugin_manager:
        raise HTTPException(status_code=503, detail="Plugin manager not available")
    
    try:
        success = _plugin_manager.configure_plugin(extension_id, config.config)
        
        if not success:
            raise HTTPException(status_code=404, detail="Extension not found")
        
        return {"message": f"Extension {extension_id} configuration updated successfully"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update extension config: {e}")
        raise HTTPException(status_code=500, detail=str(e))

