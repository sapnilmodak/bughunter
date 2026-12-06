"""
Version-aware Android permission database, generated from AOSP framework
manifests (see scripts/generate_android_permissions.py).

A permission the database does not know (third-party, vendor, or newer than the
data) is reported as unknown; it is never guessed from its name.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

_DATA = Path(__file__).parent / "data" / "android_permissions.json"


@lru_cache(maxsize=1)
def database() -> Dict[str, Any]:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def lookup(name: str, api_level: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """
    Facts about a platform permission as defined at `api_level` (clamped to the
    covered range; the nearest definition is used when the permission did not
    exist at that level). Returns None for permissions not defined by AOSP.
    """
    db = database()
    history = db["permissions"].get(name)
    if not history:
        return None
    level = db["max_api"] if api_level is None else api_level
    level = max(db["min_api"], min(db["max_api"], level))

    row = next((item for item in history if item[0] <= level <= item[1]), None)
    exists = row is not None
    if row is None:
        earlier = [item for item in history if item[1] < level]
        row = earlier[-1] if earlier else history[0]

    tokens = row[2].split("|")
    base = tokens[0]
    flags = [item for item in row[3].split("|") if item]
    if base == "signatureOrSystem":
        base = "signature"
        tokens.append("privileged")

    first, last = history[0][0], history[-1][1]
    return {
        "name": name,
        "protection_level": base,
        "protection_flags": tokens[1:],
        "permission_flags": flags,
        "runtime": base == "dangerous",
        "special_access": "appop" in tokens[1:],
        "restricted": any(item in flags for item in ("hardRestricted", "softRestricted")),
        "defined_at_api": exists,
        "added_in": f"<={first}" if first == db["min_api"] else str(first),
        "removed_after": None if last == db["max_api"] else last,
        "evaluated_api": level,
    }


def describe(
    requested: List[Dict[str, Any]],
    target_sdk: Optional[int],
    declared: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """
    Classify each <uses-permission>. `requested` items carry name,
    max_sdk_version and sdk23_only; `declared` maps app-defined permission names
    to their protection level.
    """
    declared = declared or {}
    results = []
    for item in requested:
        name = item["name"]
        # Protection level comes from the device's platform, so classify against
        # the newest definition; targetSdk only decides how a request behaves.
        info = lookup(name)
        entry: Dict[str, Any] = {
            "name": name,
            "declared": True,
            "max_sdk_version": item.get("max_sdk_version"),
            "sdk23_only": bool(item.get("sdk23_only")),
        }
        if info:
            entry.update(info)
            entry["source"] = "android"
        elif name in declared:
            entry.update(source="app", protection_level=declared[name],
                         runtime=declared[name] == "dangerous", special_access=False, restricted=False)
        else:
            entry.update(source="unknown", protection_level="unknown",
                         runtime=False, special_access=False, restricted=False)

        # "effective": would the platform consider this request on a device at
        # the app's target level. "grant": what static analysis can say.
        notes = []
        effective = True
        maximum = item.get("max_sdk_version")
        if maximum is not None and target_sdk is not None and maximum < target_sdk:
            effective = False
            notes.append(f"Not requested on devices above API {maximum} (maxSdkVersion).")
        if info:
            added = info["added_in"]
            if added.isdigit() and target_sdk is not None and int(added) > target_sdk:
                notes.append(f"Added in API {added}, above targetSdk {target_sdk}; applies on newer devices.")
            if info["removed_after"] is not None:
                effective = False
                notes.append(f"No longer defined by the platform after API {info['removed_after']}.")
        entry["effective_at_target_sdk"] = effective

        level = entry["protection_level"]
        if entry["source"] == "unknown":
            grant = "unknown"
        elif entry["special_access"]:
            grant = "special_access_user_setting"
        elif level == "normal":
            grant = "granted_at_install"
        elif level == "dangerous":
            grant = "runtime_user_decision"
        elif level in ("signature", "internal"):
            grant = "signature_or_privileged_only"
        else:
            grant = "unknown"
        entry["grant"] = grant
        entry["notes"] = notes
        results.append(entry)
    return results


def summarize(entries: List[Dict[str, Any]]) -> Dict[str, int]:
    return {
        "declared": len(entries),
        "dangerous": sum(1 for e in entries if e["protection_level"] == "dangerous"),
        "special_access": sum(1 for e in entries if e.get("special_access")),
        "restricted": sum(1 for e in entries if e.get("restricted")),
        "normal": sum(1 for e in entries if e["protection_level"] == "normal" and not e.get("special_access")),
        "unknown": sum(1 for e in entries if e["source"] == "unknown"),
    }
