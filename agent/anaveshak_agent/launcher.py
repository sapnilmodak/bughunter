"""Activation of a staged release at service start (`run` / `once`). This is the INSTALLED package's code: the part an administrator put in a location the agent's account cannot write.

The state directory IS writable by that account, so nothing in it is believed. Before any staged code runs, every start:
  1. checks the stored manifest against a release key pinned in the administrator's configuration (agent.json), then signature, version, platform, artifact size and SHA-256, and the archive layout;
  2. writes the verified bytes into a NEW private directory under state/runtime (never an extraction made earlier) and imports the package from there, in this process;
  3. counts the service start. A release that did not prove itself (see `updates.confirm_activation`) in MAX_UNCONFIRMED_STARTS starts is not started again.
Any failure leaves the installed version running, drops the selection, writes an audit event and queues a `failed` report for the deployment.

The contract with a staged release is small: its `anaveshak_agent.__main__.main(argv)` is called, and the package carries `LAUNCH` = {"installed_version", "version", "intact", "events"}.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from anaveshak_agent import VERSION
from anaveshak_agent.audit import AgentAuditLogger
from anaveshak_agent.config import AgentConfig
from anaveshak_agent.protocol import sha256_hex
from anaveshak_agent.state import StateStore
from anaveshak_agent.updates import META_FILE, confirm_activation, verify_stored_release, vkey

PACKAGE = "anaveshak_agent"
MAX_UNCONFIRMED_STARTS = 3


def _package_modules() -> Dict[str, Any]:
    return {n: m for n, m in list(sys.modules.items()) if n == PACKAGE or n.startswith(PACKAGE + ".")}


def _tree(directory: str) -> Dict[str, str]:
    """{relative name: SHA-256} of everything below `directory`; a link or an unreadable entry gets a value that matches no digest."""
    out: Dict[str, str] = {}
    for root, dirs, files in os.walk(directory):
        for name in files + [d for d in dirs if os.path.islink(os.path.join(root, d))]:
            path = os.path.join(root, name)
            rel = os.path.relpath(path, directory).replace(os.sep, "/")
            try:
                if os.path.islink(path):
                    out[rel] = "link"
                else:
                    with open(path, "rb") as f:
                        out[rel] = sha256_hex(f.read())
            except OSError:
                out[rel] = "unreadable"
    return out


def _extract(state_dir: str, version: str, files: Dict[str, bytes]) -> str:
    base = os.path.join(state_dir, "runtime")
    os.makedirs(base, mode=0o700, exist_ok=True)
    target = tempfile.mkdtemp(prefix=f"{version}-", dir=base)
    for name, data in files.items():                                  # names were checked by updates.read_archive
        path = os.path.join(target, *name.split("/"))
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path, "xb") as f:
            f.write(data)
    return target


def _load(directory: str, version: str, files: Dict[str, bytes]) -> Callable[[List[str]], int]:
    """Replace the imported agent package by the one in `directory`. On any failure the installed modules are put back and the exception propagates."""
    saved = _package_modules()
    flag, env = sys.dont_write_bytecode, os.environ.get("PYTHONDONTWRITEBYTECODE")
    sys.dont_write_bytecode = True                                    # nothing may appear next to the verified files, in this process or in the diagnostic child processes
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    for name in saved:
        del sys.modules[name]
    sys.path.insert(0, directory)
    try:
        import anaveshak_agent as staged
        if not os.path.abspath(staged.__file__).startswith(directory + os.sep) or staged.VERSION != version:
            raise ImportError("the imported package is not the verified release")
        expected = {name: sha256_hex(data) for name, data in files.items()}
        staged.LAUNCH = {"installed_version": VERSION, "version": version, "intact": lambda: _tree(directory) == expected}
        import anaveshak_agent.__main__ as entry
        return entry.main
    except BaseException:
        for name in _package_modules():
            del sys.modules[name]
        sys.modules.update(saved)
        sys.path.remove(directory)
        sys.dont_write_bytecode = flag
        if env is None:
            os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
        else:
            os.environ["PYTHONDONTWRITEBYTECODE"] = env
        raise


def _abandon(store: StateStore, audit: AgentAuditLogger, version: Any, reason: str, clock) -> None:
    """Drop the selection, audit why, and tell the control plane (a `failed` target pauses a running rollout)."""
    audit.emit("update.activation_failed", {"version": str(version)[:20], "running": VERSION, "reason": reason[:200]})
    try:
        deployment = None
        try:
            with open(os.path.join(store.dir, "releases", str(version), META_FILE), "rb") as f:
                deployment = json.loads(f.read(65536)).get("deployment_id")
        except (OSError, ValueError, AttributeError):
            pass
        st = store.read("release") or {}
        hist = (st.get("history") or []) + [{"from": version, "to": VERSION, "at": clock(), "activation_failed": True}]
        if deployment:
            store.write("update_report", {"deployment_id": deployment, "status": "failed", "version": None,
                                          "detail": f"activation of {version} failed, running the installed {VERSION}: {reason[:180]}"})
        store.write("release", {"current": None, "previous": None, "history": hist[-20:], "restart_required": False})
    except (OSError, TypeError, AttributeError) as exc:               # the installed version still runs; the next start verifies again
        audit.emit("update.activation_state_error", {"reason": type(exc).__name__})


def run_staged(cfg: AgentConfig, argv: List[str], command: str, tags: List[str], clock=time.time) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    """(exit code, []) when a staged release ran this command; (None, audit events to ship) when the installed code has to run it."""
    store = StateStore(cfg.state_dir)
    audit = AgentAuditLogger(cfg.state_dir, clock)
    if command == "run":                                              # extractions left behind by a killed service
        shutil.rmtree(os.path.join(store.dir, "runtime"), ignore_errors=True)
    st = store.read("release")
    version = st.get("current") if isinstance(st, dict) else None
    if not version or version == VERSION:
        return None, audit.drain(20)
    directory = None
    try:
        if vkey(version) < vkey(VERSION):                             # the administrator installed something newer since: not a failure, and older code never replaces it
            audit.emit("update.activation_superseded", {"staged": version, "installed": VERSION})
            store.write("release", {**st, "current": None, "previous": None, "restart_required": False})
            return None, audit.drain(20)
        act = store.read("activation") or {}
        starts = int(act.get("unconfirmed_starts", 0)) if act.get("version") == version else 0
        if starts >= MAX_UNCONFIRMED_STARTS:
            raise RuntimeError(f"it was started {starts} times without ever running successfully (crash loop)")
        files = verify_stored_release(os.path.join(store.dir, "releases", version), version, cfg.release_keys, tags)
        directory = _extract(store.dir, version, files)
        if command == "run":                                          # only service starts count; a manual `once` neither uses up nor restores attempts
            store.write("activation", {"version": version, "unconfirmed_starts": starts + 1, "confirmed": False, "started_at": clock()})
        entry = _load(directory, version, files)
    except (Exception, SystemExit) as exc:
        if directory:
            shutil.rmtree(directory, ignore_errors=True)
        _abandon(store, audit, version, f"{type(exc).__name__}: {exc}", clock)
        return None, audit.drain(20)
    audit.emit("update.activated", {"version": version, "installed": VERSION, "command": command})
    sys.modules[PACKAGE].LAUNCH["events"] = audit.drain(20)           # handed to the release so that it ships them with its first sync
    try:
        try:
            code = entry(argv)
        except KeyboardInterrupt:
            raise
        except BaseException as exc:                                  # let the supervisor restart: the start counter decides when to give up
            audit.emit("update.activated_release_crashed", {"version": version, "error": type(exc).__name__})
            raise
        if code == 0 and command == "run":                            # a clean service stop
            confirm_activation(store, version)
        return code, []
    finally:
        shutil.rmtree(directory, ignore_errors=True)
