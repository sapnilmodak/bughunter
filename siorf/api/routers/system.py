"""
System Router - System control endpoints (kill switch, autonomous mode)
"""

import asyncio
import os
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel

from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.config import get_config
from siorf.core.kill_switch import get_kill_switch
from siorf.core.memory_monitor import MemoryMonitor
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/system", tags=["system"])
logger = Logger.get_logger(__name__)


class AutonomousToggleRequest(BaseModel):
    """Request to toggle autonomous mode."""
    enabled: bool


class AutonomousStatusResponse(BaseModel):
    """Response with autonomous mode status."""
    enabled: bool
    message: str


class ToolkitToolStatus(BaseModel):
    """Status for a binary toolkit command."""
    name: str
    label: str
    category: str
    installed: bool
    path: Optional[str] = None


class BinaryToolkitStatusResponse(BaseModel):
    """Production binary toolkit inventory."""
    status: str
    mode: str
    validated: bool
    installed_count: int
    total_count: int
    missing_count: int
    manifest_path: str
    checked_at: float
    tools: List[ToolkitToolStatus]


TOOLKIT_COMMANDS = [
    ("afl-fuzz", "AFL++", "Fuzzing"),
    ("readelf", "readelf", "ELF inspection"),
    ("objdump", "objdump", "Disassembly"),
    ("strings", "strings", "String recovery"),
    ("patchelf", "patchelf", "ELF patching"),
    ("binwalk", "binwalk", "Firmware"),
    ("fls", "fls", "Sleuthkit"),
    ("mmls", "mmls", "Sleuthkit"),
    ("fsstat", "fsstat", "Sleuthkit"),
    ("img_stat", "img_stat", "Sleuthkit"),
    ("mkfs.ubifs", "mkfs.ubifs", "MTD/UBIFS"),
    ("ubinize", "ubinize", "MTD/UBI"),
    ("unsquashfs", "unsquashfs", "Firmware FS"),
    ("kpartx", "kpartx", "Disk mapping"),
    ("fdisk", "fdisk", "Disk layout"),
    ("mount", "mount", "util-linux"),
    ("losetup", "losetup", "util-linux"),
    ("7z", "7z", "Archives"),
    ("tar", "tar", "Archives"),
    ("gzip", "gzip", "Archives"),
    ("xz", "xz", "Archives"),
    ("hexedit", "hexedit", "Hex"),
    ("xxd", "xxd", "Hex"),
    ("hexdump", "hexdump", "Hex"),
    ("qemu-x86_64-static", "QEMU x86_64", "Emulation"),
    ("qemu-arm-static", "QEMU ARM", "Emulation"),
    ("qemu-aarch64-static", "QEMU AArch64", "Emulation"),
]


def _read_toolkit_manifest(manifest_path: str) -> Dict[str, str]:
    path = Path(manifest_path)
    if not path.exists():
        return {}

    values: Dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


@router.post("/autonomous/toggle", response_model=AutonomousStatusResponse)
async def toggle_autonomous_mode(
    request: AutonomousToggleRequest,
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_AUTONOMOUS_TOGGLE))
) -> AutonomousStatusResponse:
    """
    Toggle autonomous mode on/off.
    
    This is a kill switch for autonomous operations. When disabled,
    all autonomous agents will stop executing.
    
    Args:
        request: Toggle request with enabled flag
        current_user: Current authenticated user (must have SYSTEM_AUTONOMOUS_TOGGLE permission)
        
    Returns:
        Autonomous mode status
    """
    kill_switch = get_kill_switch()
    
    try:
        if request.enabled:
            kill_switch.enable()
            message = "Autonomous mode ENABLED. All autonomous agents are now active."
        else:
            kill_switch.disable()
            message = "Autonomous mode DISABLED. All autonomous operations have been stopped."
        
        logger.info(f"User {current_user.get('username', 'unknown')} toggled autonomous mode to {request.enabled}")
        
        return AutonomousStatusResponse(
            enabled=kill_switch.is_enabled(),
            message=message
        )
    except Exception as e:
        logger.error(f"Failed to toggle autonomous mode: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="Failed to toggle autonomous mode"
        )


@router.get("/autonomous/status", response_model=AutonomousStatusResponse)
async def get_autonomous_status(
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
) -> AutonomousStatusResponse:
    """
    Get current autonomous mode status.
    
    Args:
        current_user: Current authenticated user (must have SYSTEM_ADMIN permission)
        
    Returns:
        Autonomous mode status
    """
    kill_switch = get_kill_switch()
    enabled = kill_switch.is_enabled()
    
    return AutonomousStatusResponse(
        enabled=enabled,
        message="Autonomous mode is ENABLED" if enabled else "Autonomous mode is DISABLED"
    )


@router.get("/resources")
async def get_system_resources(
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
) -> Dict[str, Any]:
    """Memory/CPU of the API runtime and the resource state derived from it."""
    config = get_config().config.get("resource_manager", {})
    # CPU sampling blocks briefly, so keep it off the event loop.
    return await asyncio.to_thread(MemoryMonitor(config=config).snapshot)


@router.get("/binary-toolkit", response_model=BinaryToolkitStatusResponse)
async def get_binary_toolkit_status(
    current_user: Dict = Depends(require_permission(Permission.SYSTEM_ADMIN))
) -> BinaryToolkitStatusResponse:
    """Return live binary-analysis toolkit availability for the UI."""
    manifest_path = os.getenv("BINARY_TOOLKIT_MANIFEST", "/etc/bug-hunter/binary-toolkit.manifest")
    manifest = _read_toolkit_manifest(manifest_path)

    tools = [
        ToolkitToolStatus(
            name=name,
            label=label,
            category=category,
            installed=bool(path := shutil.which(name)),
            path=path,
        )
        for name, label, category in TOOLKIT_COMMANDS
    ]
    installed_count = sum(1 for tool in tools if tool.installed)
    missing_count = len(tools) - installed_count

    manifest_validated = manifest.get("validated", "").lower() == "true"
    validated = missing_count == 0 and (manifest_validated or not manifest)

    return BinaryToolkitStatusResponse(
        status="installed" if missing_count == 0 else "partial",
        mode=manifest.get("mode", "container"),
        validated=validated,
        installed_count=installed_count,
        total_count=len(tools),
        missing_count=missing_count,
        manifest_path=manifest_path,
        checked_at=time.time(),
        tools=tools,
    )

