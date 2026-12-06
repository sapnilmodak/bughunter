"""A small JSON-Schema subset validator (the agent depends only on `cryptography`). Supports exactly what the capability catalog uses: type, properties, required, additionalProperties,
enum, minimum, maximum, minLength, maxLength, pattern, minItems, maxItems, uniqueItems, items, minProperties, maxProperties, default. Anything else in a schema is an error, so a schema can
never silently weaken validation. `tests/agent` compares its verdicts with the `jsonschema` library."""
from __future__ import annotations

import re
from typing import Any, Dict, List

KNOWN = {"type", "properties", "required", "additionalProperties", "enum", "minimum", "maximum", "minLength", "maxLength", "pattern", "minItems", "maxItems", "uniqueItems", "items", "minProperties",
         "maxProperties", "default", "x-type", "description"}


class SchemaError(ValueError):
    pass


def _type_ok(v: Any, t: str) -> bool:
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "string":
        return isinstance(v, str)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    if t == "boolean":
        return isinstance(v, bool)
    raise SchemaError(f"unsupported type {t}")


def validate(schema: Dict[str, Any], value: Any, path: str = "$") -> None:
    unknown = set(schema) - KNOWN
    if unknown:
        raise SchemaError(f"unsupported schema keywords {sorted(unknown)}")
    t = schema.get("type")
    if t and not _type_ok(value, t):
        raise SchemaError(f"{path}: expected {t}")
    if "enum" in schema and value not in schema["enum"]:
        raise SchemaError(f"{path}: not one of {schema['enum']}")
    if isinstance(value, bool):
        return
    if isinstance(value, (int, float)):
        if "minimum" in schema and value < schema["minimum"]:
            raise SchemaError(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise SchemaError(f"{path}: above maximum")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise SchemaError(f"{path}: too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise SchemaError(f"{path}: too long")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            raise SchemaError(f"{path}: does not match the required pattern")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise SchemaError(f"{path}: too few items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise SchemaError(f"{path}: too many items")
        if schema.get("uniqueItems") and len({repr(x) for x in value}) != len(value):
            raise SchemaError(f"{path}: items must be unique")
        if "items" in schema:
            for i, x in enumerate(value):
                validate(schema["items"], x, f"{path}[{i}]")
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for r in schema.get("required", []):
            if r not in value:
                raise SchemaError(f"{path}: '{r}' is required")
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            if extra:
                raise SchemaError(f"{path}: unexpected properties {sorted(extra)}")
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            raise SchemaError(f"{path}: too few properties")
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            raise SchemaError(f"{path}: too many properties")
        for k, v in value.items():
            if k in props:
                validate(props[k], v, f"{path}.{k}")


def with_defaults(schema: Dict[str, Any], value: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(value)
    for k, spec in (schema.get("properties") or {}).items():
        if k not in out and "default" in spec:
            out[k] = spec["default"]
    return out
