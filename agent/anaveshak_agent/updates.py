"""Agent update manager: verifies and stages a new release, moves the selection pointer, and keeps the previous version for rollback.

An offer is accepted only if ALL of these hold: the offer envelope is signed by the pinned control-plane key and addressed to this agent; the release manifest is signed by a RELEASE key the agent
already trusts (pinned at enrollment or delivered in its signed policy; a key that merely arrives inside the offer is not trusted) AND that the administrator pinned in the local configuration
(`release_keys` in agent.json, without which the release could never be activated); platform and channel match; the version is higher than the running one (a downgrade needs BOTH the offer and
the agent's own signed policy to allow it, and never goes below the installed version); the artifact has exactly the signed size and SHA-256; the artifact is a well-formed archive of this package
whose declared VERSION equals the manifest version.

Staging stores the signed manifest, its signature and the artifact itself under releases/<version>/ (no extracted code) and moves the pointer. The running process keeps its code. At the next
service start `launcher.py` (part of the installed package) verifies everything again and runs the code from a fresh extraction. "applied" therefore means "verified, staged and selected for the
next start"; the version the agent reports is always the one that is actually running.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import tarfile
from typing import Any, Callable, Dict, List, Optional, Sequence

import anaveshak_agent
from anaveshak_agent import VERSION
from anaveshak_agent.protocol import MAX_ARTIFACT, canonical, sha256_hex, verify_ed25519, verify_envelope
from anaveshak_agent.state import StateStore

SEMVER = re.compile(r"^(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")
RELEASE_FORMAT = "anaveshak-agent-release/1"
ARTIFACT_FILE = "artifact.tar.gz"
META_FILE = "release.json"
MAX_MEMBERS = 2000
MAX_MEMBER = 10 * 1024 * 1024
MAX_UNPACKED = 100 * 1024 * 1024


def vkey(v: str) -> tuple:
    m = SEMVER.match(v or "")
    if not m:
        raise ValueError("bad version")
    return tuple(int(x) for x in m.groups())


def _norm(pem: str) -> str:
    return "".join(pem.split())


class UpdateRejected(Exception):
    pass


def installed_version() -> str:
    """Version of the package the administrator installed. `launcher.py` sets LAUNCH on a staged package; without it the running package IS the installed one."""
    info = getattr(anaveshak_agent, "LAUNCH", None)
    return info["installed_version"] if info else VERSION


def key_trusted(pem: Any, keys: Sequence[str]) -> bool:
    return isinstance(pem, str) and bool(pem) and _norm(pem) in [_norm(k) for k in keys]


def platform_matches(platform: Any, tags: Sequence[str]) -> bool:
    return platform in tags or (platform == "linux" and "container" in tags)


def read_archive(version: str, data: bytes) -> Dict[str, bytes]:
    """{member name: content} of a well-formed archive of this package that declares `version`; raises UpdateRejected otherwise. Nothing is written to disk."""
    files: Dict[str, bytes] = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        members = tf.getmembers()
        if len(members) > MAX_MEMBERS:
            raise UpdateRejected("archive has too many entries")
        for m in members:
            parts = m.name.split("/")
            if any(p in ("", ".", "..") or "\\" in p or ":" in p or "\0" in p for p in parts) or not (m.isreg() or m.isdir()):
                raise UpdateRejected(f"unsafe archive member {m.name!r}")
            if not m.name.startswith("anaveshak_agent/"):
                raise UpdateRejected("archive must contain only the anaveshak_agent package")
            if m.isdir():
                continue
            total += m.size
            if m.size > MAX_MEMBER or total > MAX_UNPACKED:
                raise UpdateRejected("archive member too large")
            if m.name in files:
                raise UpdateRejected(f"unsafe archive member {m.name!r} (listed twice)")
            files[m.name] = tf.extractfile(m).read()
    if f'VERSION = "{version}"' not in files.get("anaveshak_agent/__init__.py", b"").decode(errors="replace"):
        raise UpdateRejected("the package inside the archive does not declare the signed version")
    return files


def verify_stored_release(directory: str, version: str, trusted_keys: Sequence[str], tags: Sequence[str]) -> Dict[str, bytes]:
    """Everything that must hold before staged code may run, checked from scratch against what is on disk now. Only `trusted_keys` (from the administrator's configuration, never from the
    state directory) are a trust anchor here. Returns the verified files, read from the verified bytes."""
    try:
        with open(os.path.join(directory, META_FILE), "rb") as f:
            meta = json.loads(f.read(65536))
        with open(os.path.join(directory, ARTIFACT_FILE), "rb") as f:
            data = f.read(MAX_ARTIFACT + 1)
        man, sig, pub = meta["manifest"], meta["publisher_signature"], meta["publisher_public_key"]
        fmt, ver, platform, size, sha = man["format"], man["version"], man["platform"], man["artifact_size"], man["artifact_sha256"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise UpdateRejected(f"the staged release is missing or unreadable ({type(exc).__name__})")
    if not key_trusted(pub, trusted_keys):
        raise UpdateRejected("the release publisher is not pinned in release_keys of the local agent configuration")
    if not verify_ed25519(pub, canonical(man), sig):
        raise UpdateRejected("release signature does not verify")
    if fmt != RELEASE_FORMAT or ver != version:
        raise UpdateRejected("the staged manifest is not for the selected version")
    if not platform_matches(platform, tags):
        raise UpdateRejected(f"release is for platform '{platform}', this agent is {list(tags)}")
    if len(data) > MAX_ARTIFACT or len(data) != size or sha256_hex(data) != sha:
        raise UpdateRejected("the staged artifact does not match the signed size/SHA-256")
    return read_archive(version, data)


def confirm_activation(store: StateStore, version: str) -> None:
    """The staged release `version` proved it can run: its unconfirmed start counter is cleared."""
    act = store.read("activation")
    if act and act.get("version") == version and act.get("unconfirmed_starts"):
        store.write("activation", {**act, "unconfirmed_starts": 0, "confirmed": True})


class UpdateManager:
    def __init__(self, store: StateStore, agent_id: str, fleet_key_pem: str, pinned_release_keys: List[str], platform_tags: List[str], clock, audit=None, activation_keys: Sequence[str] = ()):
        self.store, self.agent_id, self.fleet_key, self.pinned, self.tags, self.clock, self.audit = store, agent_id, fleet_key_pem, pinned_release_keys, platform_tags, clock, audit
        self.activation_keys = list(activation_keys)
        self.root = os.path.join(store.dir, "releases")

    def release_state(self) -> Dict[str, Any]:
        return self.store.read("release", {"current": None, "previous": None, "history": []})

    def running_version(self) -> str:
        """The code executing right now. This is what is reported to the control plane."""
        return VERSION

    def selected_version(self) -> str:
        """What the next service start is meant to run (never older than the installed package)."""
        cur, base = self.release_state().get("current"), installed_version()
        return cur if cur and SEMVER.match(cur) and vkey(cur) >= vkey(base) else base

    def _log(self, ev: str, detail: Any) -> None:
        if self.audit:
            self.audit.emit(ev, detail)

    def handle(self, env: Any, download: Callable[[str], bytes], policy: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Returns the status report for the control plane: {deployment_id, status, version, detail}."""
        if not verify_envelope(self.fleet_key, env, "update"):
            raise UpdateRejected("update offer is unsigned or does not verify against the pinned control-plane key")
        p = env["payload"]
        did = p.get("deployment_id")
        try:
            if p.get("agent_id") != self.agent_id:
                raise UpdateRejected("offer is addressed to another agent")
            if not isinstance(p.get("not_after"), (int, float)) or p["not_after"] <= self.clock():
                raise UpdateRejected("offer has expired")
            if p.get("action") == "rollback":
                return self.rollback(did)
            if p.get("action") != "update":
                raise UpdateRejected("unknown update action")
            if not policy:
                raise UpdateRejected("no valid policy: updates are not applied without one")
            rel = p.get("release") or {}
            man = rel.get("manifest") or {}
            if man.get("format") != RELEASE_FORMAT:
                raise UpdateRejected("unsupported release manifest format")
            if not key_trusted(rel.get("publisher_public_key"), self.pinned + list(policy.get("release_keys") or [])):
                raise UpdateRejected("the release is signed by a key this agent does not trust")
            if not verify_ed25519(rel["publisher_public_key"], canonical(man), rel.get("publisher_signature", "")):
                raise UpdateRejected("release signature does not verify (artifact not authorised by a trusted release key)")
            if not platform_matches(man.get("platform"), self.tags):
                raise UpdateRejected(f"release is for platform '{man.get('platform')}', this agent is {self.tags}")
            if man.get("channel") != policy["config"]["update_channel"]:
                raise UpdateRejected("release channel does not match the policy's update channel")
            running, selected, new = self.running_version(), self.selected_version(), man["version"]
            if man.get("min_agent_version") and vkey(running) < vkey(man["min_agent_version"]):
                raise UpdateRejected(f"release needs agent >= {man['min_agent_version']} (running {running})")
            floor = max(running, selected, key=vkey)
            pending_again = new == selected and new != running               # the same release offered again before the restart that activates it
            if vkey(new) <= vkey(floor) and not pending_again and not (p.get("allow_downgrade") and policy["config"].get("allow_downgrade")):
                raise UpdateRejected(f"version {new} is not newer than {floor} and downgrades are not permitted by policy")
            if vkey(new) < vkey(installed_version()):
                raise UpdateRejected(f"version {new} is older than the installed version {installed_version()}, which the agent never goes below (reinstall to downgrade)")
            if not key_trusted(rel["publisher_public_key"], self.activation_keys):
                raise UpdateRejected("the release publisher is not pinned in release_keys of the local agent configuration (agent.json), so this release could never be activated")
            if not isinstance(man.get("artifact_size"), int) or not 0 < man["artifact_size"] <= MAX_ARTIFACT:
                raise UpdateRejected("artifact size is out of bounds")
            data = download(p["artifact_path"])
            if len(data) != man["artifact_size"] or sha256_hex(data) != man["artifact_sha256"]:
                raise UpdateRejected("downloaded artifact does not match the signed size/SHA-256")
            self._stage(new, data, {"manifest": man, "publisher_signature": rel["publisher_signature"], "publisher_public_key": rel["publisher_public_key"], "deployment_id": did})
            st = self.release_state()
            hist = (st.get("history") or []) + [{"from": selected, "to": new, "at": self.clock()}]
            prev = running if running != new else st.get("previous")
            self.store.write("release", {"current": new, "previous": prev, "history": hist[-20:], "restart_required": new != running})
            self._forget_attempts(new)
            self._log("update.applied", {"running": running, "to": new, "deployment_id": did})
            when = "takes effect at the next service restart" if new != running else "already running"
            return {"deployment_id": did, "status": "applied", "version": new, "detail": f"staged {new} (running {running}); {when}; previous version {prev} kept for rollback"}
        except (UpdateRejected, ValueError, KeyError, tarfile.TarError, OSError) as exc:
            self._log("update.rejected", {"deployment_id": did, "reason": str(exc)[:200]})
            return {"deployment_id": did, "status": "failed", "version": None, "detail": f"{type(exc).__name__}: {str(exc)[:200]}"}

    def _forget_attempts(self, version: str) -> None:
        """A version selected again by a fresh instruction gets a fresh set of start attempts (not the one that is running now)."""
        act = self.store.read("activation")
        if act and act.get("version") == version and version != self.running_version():
            self.store.delete("activation")

    def _stage(self, version: str, data: bytes, meta: Dict[str, Any]) -> None:
        read_archive(version, data)                                   # refuse a malformed archive now; the activation reads it again from disk
        dest = os.path.join(self.root, version)
        tmp = dest + ".staging"
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp, mode=0o700)
        for name, blob in ((ARTIFACT_FILE, data), (META_FILE, json.dumps(meta, sort_keys=True).encode())):
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
        shutil.rmtree(dest, ignore_errors=True)
        os.replace(tmp, dest)

    def rollback(self, did: Optional[str]) -> Dict[str, Any]:
        st = self.release_state()
        prev, base = st.get("previous"), installed_version()
        available = bool(prev) and (prev == base or (vkey(prev) > vkey(base) and os.path.isfile(os.path.join(self.root, prev, ARTIFACT_FILE))))
        if not available:
            self._log("update.rollback_failed", {"reason": "no previous trusted version available"})
            return {"deployment_id": did, "status": "failed", "version": None, "detail": "no previous trusted version is available on this agent"}
        cur, running = self.selected_version(), self.running_version()
        self.store.write("release", {"current": prev, "previous": None, "history": ((st.get("history") or []) + [{"from": cur, "to": prev, "at": self.clock(), "rollback": True}])[-20:],
                                     "restart_required": prev != running})
        self._forget_attempts(prev)
        self._log("update.rolled_back", {"from": cur, "to": prev, "running": running})
        when = f"takes effect at the next service restart (running {running})" if prev != running else "already running"
        return {"deployment_id": did, "status": "rolled_back", "version": prev, "detail": f"switched back to {prev}; {when}"}
