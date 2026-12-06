"""Module input validation. Two layers, both server side:

1. JSON Schema validation against the module's declared `input_schema` (types, bounds, enums, required fields, unknown parameters rejected).
2. Semantic validation of fields tagged `x-type`: asset_ref (must exist in THIS workspace: cross-tenant references are refused), ip, hostname, url, port, secret_ref (a reference such
   as `secret:vault/path`, never a secret value). Hosts follow the same rules as Phase 4B endpoints (no link-local/metadata, loopback only when explicitly enabled).

Nothing here accepts executable content: a schema that declares command/script/payload-style parameters is refused at manifest validation, and unknown keys fail `additionalProperties`."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from jsonschema import Draft202012Validator

from siorf.redteam_ops.base import check_host
from siorf.intelligence.errors import IntelligenceError

SECRET_REF_RE = re.compile(r"^secret:[A-Za-z0-9_./-]{1,100}$")
SECRET_NAME_RE = re.compile(r"(password|passwd|secret|token|api_?key|private_?key|credential)", re.I)


def schema_errors(schema: Dict[str, Any], data: Any) -> List[str]:
    return sorted(f"{'/'.join(str(p) for p in e.absolute_path) or '(input)'}: {e.message}"[:240] for e in Draft202012Validator(schema).iter_errors(data))[:20]


def _typed_fields(schema: Dict[str, Any]) -> List[Tuple[str, str]]:
    return [(name, spec["x-type"]) for name, spec in (schema.get("properties") or {}).items() if isinstance(spec, dict) and "x-type" in spec]


async def validate_input(db: Any, ws: str, schema: Dict[str, Any], data: Any) -> Dict[str, Any]:
    """Returns {valid, errors, targets, asset_ids}. `targets` are the network targets (host, port) the module would touch: they feed scope checks and the runner's egress allowlist."""
    errors = schema_errors(schema, data)
    targets: List[Dict[str, Any]] = []
    assets: List[str] = []
    if errors or not isinstance(data, dict):
        return {"valid": False, "errors": errors or ["input must be a JSON object"], "targets": [], "asset_ids": []}
    for name, typ in _typed_fields(schema):
        if name not in data:
            continue
        v = data[name]
        try:
            if typ == "asset_ref":
                row = await db.fetchone("SELECT asset_id, asset_type, canonical_key, display_name FROM ic_assets WHERE workspace_id=? AND asset_id=?", (ws, str(v)))
                if not row:
                    errors.append(f"{name}: asset '{str(v)[:64]}' is not registered in this workspace")
                else:
                    assets.append(row["asset_id"])
            elif typ == "ip":
                ipaddress.ip_address(str(v))
                targets.append({"host": check_host(str(v)), "port": None, "field": name})
            elif typ == "hostname":
                targets.append({"host": check_host(str(v)), "port": None, "field": name})
            elif typ == "url":
                p = urlparse(str(v))
                if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
                    errors.append(f"{name}: must be an http(s) URL without credentials")
                else:
                    targets.append({"host": check_host(p.hostname), "port": p.port or (443 if p.scheme == "https" else 80), "field": name})
            elif typ == "port":
                if not (isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 65535):
                    errors.append(f"{name}: must be an integer 1-65535")
                else:
                    for t in targets:
                        if t["port"] is None:
                            t["port"] = v
                    targets.append({"host": None, "port": v, "field": name, "_port_only": True})
            elif typ == "secret_ref":
                if not SECRET_REF_RE.match(str(v)):
                    errors.append(f"{name}: must be a secret reference like 'secret:vault/path', never the secret value")
            else:
                errors.append(f"{name}: unsupported x-type '{typ}'")
        except (ValueError, IntelligenceError) as exc:
            errors.append(f"{name}: {str(exc)[:160]}")
    for k, v in data.items():                                          # defence in depth: a value placed under a secret-looking name that is not a reference
        if SECRET_NAME_RE.search(k) and not SECRET_REF_RE.match(str(v)):
            errors.append(f"{k}: secret values are never accepted, pass a 'secret:' reference")
    # join separate host/port fields into complete targets; drop the helper rows
    hosts = [t for t in targets if t.get("host")]
    ports = [t["port"] for t in targets if t.get("_port_only")]
    for h in hosts:
        if h["port"] is None and ports:
            h["port"] = ports[0]
    return {"valid": not errors, "errors": errors[:20], "targets": [{k: v for k, v in t.items() if k != "_port_only"} for t in hosts], "asset_ids": assets}
