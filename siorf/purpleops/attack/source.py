"""Where ATT&CK bundles come from. Online: ONLY the official mitre-attack/attack-stix-data repository over HTTPS (fixed prefix, no redirects, size cap). Offline: a directory the operator controls
(ATTACK_OFFLINE_DIR) with `index.json` and `<domain>-<version>.json`, for air-gapped installations."""
from __future__ import annotations

import asyncio
import json
import os
import urllib.request
from typing import Any, Dict, List, Optional

PREFIX = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
COLLECTIONS = {"enterprise-attack": "Enterprise ATT&CK", "mobile-attack": "Mobile ATT&CK", "ics-attack": "ICS ATT&CK"}
MAX_BYTES = 120 * 1024 * 1024
USER_AGENT = "anaveshak-attack-sync"


class SourceError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:
        return None


def _entries(index: Dict[str, Any], domain: str) -> List[Dict[str, Any]]:
    for c in index.get("collections") or []:
        if c.get("name") == COLLECTIONS[domain]:
            return [v for v in c.get("versions") or [] if v.get("version") and v.get("url")]
    raise SourceError(f"the index lists no collection for {domain}")


class OfficialSource:
    name = "official"

    def __init__(self, timeout: float = 120.0):
        self.timeout = timeout

    def _get(self, url: str, cap: int) -> bytes:
        if not url.startswith(PREFIX):
            raise SourceError("refusing a URL outside the official ATT&CK repository")
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}), timeout=self.timeout) as r:
                data = r.read(cap + 1)
        except Exception as exc:
            raise SourceError(f"download failed: {type(exc).__name__}")
        if len(data) > cap:
            raise SourceError("download exceeds the size limit")
        return data

    async def versions(self, domain: str) -> List[Dict[str, Any]]:
        raw = await asyncio.to_thread(self._get, PREFIX + "index.json", 8 * 1024 * 1024)
        try:
            return _entries(json.loads(raw), domain)
        except ValueError:
            raise SourceError("the ATT&CK index is not valid JSON")

    async def fetch(self, domain: str, entry: Dict[str, Any]) -> bytes:
        return await asyncio.to_thread(self._get, entry["url"], MAX_BYTES)


class DirectorySource:
    name = "offline"

    def __init__(self, directory: str):
        self.dir = os.path.abspath(directory)

    def _read(self, name: str, cap: int) -> bytes:
        path = os.path.abspath(os.path.join(self.dir, name))
        if os.path.dirname(path) != self.dir:
            raise SourceError("invalid file name")
        try:
            if os.path.getsize(path) > cap:
                raise SourceError("file exceeds the size limit")
            with open(path, "rb") as f:
                return f.read()
        except OSError as exc:
            raise SourceError(f"cannot read {name}: {type(exc).__name__}")

    async def versions(self, domain: str) -> List[Dict[str, Any]]:
        try:
            entries = _entries(json.loads(await asyncio.to_thread(self._read, "index.json", 8 * 1024 * 1024)), domain)
        except ValueError:
            raise SourceError("index.json is not valid JSON")
        return entries

    async def fetch(self, domain: str, entry: Dict[str, Any]) -> bytes:
        version = str(entry["version"])
        if not version.replace(".", "").isdigit():
            raise SourceError("invalid version")
        return await asyncio.to_thread(self._read, f"{domain}-{version}.json", MAX_BYTES)


def default_source() -> Any:
    d = os.getenv("ATTACK_OFFLINE_DIR")
    return DirectorySource(d) if d else OfficialSource()
