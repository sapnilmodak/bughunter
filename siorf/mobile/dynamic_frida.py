"""Optional Frida-backed mobile dynamic instrumentation.

Gated by:

- ``SIORF_MOBILE_DYNAMIC_ENABLED`` (default ``false``) — must be set to a
  truthy value (``1`` / ``true`` / ``yes`` / ``on``) before any live attach
  or device listing runs.
- Presence of the ``frida`` Python package.

When either gate fails, every public helper returns ``available=False`` with
an explicit message. No fake device lists or fake attach success.
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional


ENV_FLAG = "SIORF_MOBILE_DYNAMIC_ENABLED"
# Frida device types that are not the machine this server runs on.
_REMOTE_DEVICE_TYPES = {"usb", "remote"}
# Android package name or iOS bundle identifier.
_APP_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_\-]*(\.[A-Za-z0-9_\-]+)+")


def _env_enabled() -> bool:
    raw = (os.getenv(ENV_FLAG) or os.getenv("SIORF_MOBILE_DYNAMIC") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _import_frida():
    try:
        import frida  # type: ignore
    except ImportError:
        return None
    return frida


def dynamic_status() -> Dict[str, Any]:
    """Report whether mobile dynamic (Frida) is usable."""
    enabled = _env_enabled()
    frida = _import_frida()
    frida_installed = frida is not None
    available = bool(enabled and frida_installed)
    if not enabled:
        message = (
            f"Mobile dynamic disabled. Set {ENV_FLAG}=true to allow Frida "
            "device listing / attach on authorized targets."
        )
    elif not frida_installed:
        message = "frida Python package is not installed"
    else:
        message = "Frida dynamic instrumentation available"
    return {
        "available": available,
        "enabled": enabled,
        "frida_installed": frida_installed,
        "env_flag": ENV_FLAG,
        "message": message,
    }


def list_devices() -> Dict[str, Any]:
    """List Frida devices when enabled and installed; otherwise unavailable."""
    status = dynamic_status()
    if not status["available"]:
        return {**status, "success": False, "devices": []}

    frida = _import_frida()
    assert frida is not None
    try:
        devices = frida.enumerate_devices()
    except Exception as exc:  # noqa: BLE001
        return {
            **status,
            "success": False,
            "devices": [],
            "message": f"Frida device enumeration failed: {exc}",
        }

    rows: List[Dict[str, Any]] = []
    for device in devices:
        rows.append(
            {
                "id": getattr(device, "id", None),
                "name": getattr(device, "name", None),
                "type": str(getattr(device, "type", "")),
            }
        )
    return {
        **status,
        "success": True,
        "devices": rows,
        "message": f"Listed {len(rows)} Frida device(s)",
    }


def attach(
    target: str,
    *,
    device_id: Optional[str] = None,
    spawn: bool = False,
) -> Dict[str, Any]:
    """Attach (or optionally spawn) a process via Frida when gated on.

    Only on a device named by ``device_id`` that is not the local machine, and
    ``spawn`` only takes an application identifier, never a path or command.

    Returns a session handle description only — does not inject hooks by
    default. Detaches immediately after confirming attach so callers can
    decide next steps. Failures never report success.
    """
    status = dynamic_status()
    if not status["available"]:
        return {
            **status,
            "success": False,
            "attached": False,
            "pid": None,
            "target": target,
        }

    def refused(message: str) -> Dict[str, Any]:
        return {
            **status,
            "success": False,
            "attached": False,
            "pid": None,
            "target": target,
            "message": message,
        }

    if not target or not str(target).strip():
        return refused("target process name or PID is required")
    if not device_id:
        return refused("device_id is required: choose a connected USB or remote device")
    if spawn and not _APP_IDENTIFIER.fullmatch(str(target)):
        return refused("spawn needs an application identifier such as com.example.app")

    frida = _import_frida()
    assert frida is not None
    session = None
    try:
        device = frida.get_device(device_id)
        kind = str(getattr(device, "type", "")).lower()
        if kind not in _REMOTE_DEVICE_TYPES:
            return refused(
                f"Device {device_id} has type '{kind}'; the server's local system and "
                "unknown device types cannot be targeted"
            )

        if spawn:
            pid = device.spawn([str(target)])
            session = device.attach(pid)
            device.resume(pid)
        else:
            # Accept numeric PID or process name
            try:
                pid_or_name: Any = int(str(target))
            except ValueError:
                pid_or_name = str(target)
            session = device.attach(pid_or_name)
            pid = getattr(session, "pid", None)

        attached_pid = pid if pid is not None else getattr(session, "pid", None)
        return {
            **status,
            "success": True,
            "attached": True,
            "pid": attached_pid,
            "target": target,
            "device_id": getattr(device, "id", device_id),
            "spawned": bool(spawn),
            "message": "Frida attach succeeded (session closed after probe)",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            **status,
            "success": False,
            "attached": False,
            "pid": None,
            "target": target,
            "message": f"Frida attach failed: {exc}",
        }
    finally:
        if session is not None:
            try:
                session.detach()
            except Exception:  # noqa: BLE001
                pass
