"""
Terraform Parser - extracts resource blocks from .tf.json (pure JSON,
Terraform's officially-equivalent JSON serialization) and .tf (native HCL,
via a minimal regex/line-based parser covering the common subset: resource
block headers, flat key=value pairs, and one level of nested blocks).

The native .tf parser is deliberately NOT a full HCL2 grammar - it does not
evaluate variable interpolation (var.x, local.x), for_each/count expansion,
dynamic blocks, or module calls. Findings from .tf are best-effort static
analysis of literal values only, same spirit as the Helm parser's
"can't fully evaluate templating" limitation. .tf.json is parsed exactly
(it's plain JSON, no evaluation gap) and should be preferred when available.
"""

import json
import re
from typing import Any, Dict, List, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class TerraformResource:
    def __init__(self, resource_type: str, name: str, config: Dict[str, Any], source_format: str):
        self.resource_type = resource_type
        self.name = name
        self.config = config
        self.source_format = source_format  # "tf.json" | "tf"


def parse_tf_json(content: str, filename: str) -> Tuple[List[TerraformResource], bool]:
    """Parse a .tf.json file (Terraform's JSON syntax, fully equivalent to native .tf)."""
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning("Failed to parse %s as JSON: %s", filename, exc)
        return [], False

    resources: List[TerraformResource] = []
    for resource_type, names in (data.get("resource", {}) or {}).items():
        if not isinstance(names, dict):
            continue
        for name, config in names.items():
            # Terraform JSON syntax wraps each resource body in a list
            # (to support the same repeated-block shape as native HCL).
            body = config[0] if isinstance(config, list) and config else config
            if isinstance(body, dict):
                resources.append(TerraformResource(resource_type, name, body, "tf.json"))
    return resources, True


# --- Minimal native .tf (HCL) parser ---------------------------------------

_RESOURCE_HEADER_RE = re.compile(
    r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{'
)
_KV_STRING_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"\s*$')
_KV_BOOL_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(true|false)\s*$', re.IGNORECASE)
_KV_NUMBER_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+(?:\.\d+)?)\s*$')
_KV_LIST_INLINE_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\[(.*)\]\s*$')
_KV_LIST_START_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\[\s*$')
_NESTED_BLOCK_HEADER_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\{')
_NESTED_BLOCK_INLINE_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*)\}\s*$')
_LABELED_BLOCK_HEADER_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s+"([^"]+)"\s*\{')
_LIST_ITEM_STRING_RE = re.compile(r'"([^"]*)"')


def _strip_comments(content: str) -> str:
    # Strips '#' and '//' line comments (not inside strings - a best-effort
    # approximation; a string literal containing '#' or '//' is rare in the
    # config values this parser cares about, e.g. CIDR blocks, ARNs).
    out_lines = []
    for line in content.splitlines():
        stripped = line
        for marker in ("#", "//"):
            idx = stripped.find(marker)
            if idx != -1 and stripped[:idx].count('"') % 2 == 0:
                stripped = stripped[:idx]
        out_lines.append(stripped)
    return "\n".join(out_lines)


def parse_tf_native(content: str, filename: str) -> Tuple[List[TerraformResource], bool]:
    """
    Best-effort parse of native .tf (HCL) resource blocks. Only literal
    key=value pairs and one level of nested blocks are captured; anything
    requiring evaluation (interpolation, for_each, dynamic blocks, function
    calls) is skipped for that key rather than guessed at.
    """
    content = _strip_comments(content)
    lines = content.splitlines()
    resources: List[TerraformResource] = []

    i = 0
    n = len(lines)
    while i < n:
        m = _RESOURCE_HEADER_RE.match(lines[i])
        if not m:
            i += 1
            continue
        resource_type, name = m.group(1), m.group(2)
        body, consumed = _parse_block_body(lines, i + 1)
        resources.append(TerraformResource(resource_type, name, body, "tf"))
        i += 1 + consumed

    return resources, True


def _merge_nested(body: Dict[str, Any], block_name: str, nested_body: Dict[str, Any]) -> None:
    """Merge a parsed nested-block body under block_name, accumulating repeats into a list
    (matches how Terraform allows a block type like `ingress { }` to repeat)."""
    existing = body.get(block_name)
    if isinstance(existing, list):
        existing.append(nested_body)
    elif existing is not None:
        body[block_name] = [existing, nested_body]
    else:
        body[block_name] = nested_body


def _parse_block_body(lines: List[str], start: int) -> Tuple[Dict[str, Any], int]:
    """Parses lines from `start` until the matching closing '}', returning (body_dict, lines_consumed)."""
    body: Dict[str, Any] = {}
    depth = 1
    i = start
    n = len(lines)

    while i < n and depth > 0:
        line = lines[i]
        stripped = line.strip()

        if stripped == "}":
            depth -= 1
            i += 1
            continue

        # `dynamic "ingress" { ... }` - a labeled block. Recurse the same
        # as an unlabeled nested block, keyed by the block's own label
        # (not the literal word "dynamic") so downstream rule lookups like
        # config.get("ingress") still find it - dynamic blocks are the
        # idiomatic way real Terraform generates repeated ingress/egress
        # rules, so flattening their contents into the parent's namespace
        # (the prior behavior) silently broke every rule that inspects a
        # specific nested-block key.
        labeled_m = _LABELED_BLOCK_HEADER_RE.match(line)
        if labeled_m and stripped.endswith("{"):
            block_name = labeled_m.group(2) if labeled_m.group(1) == "dynamic" else labeled_m.group(1)
            nested_body, consumed = _parse_block_body(lines, i + 1)
            # `dynamic "x" { content { ... } }` nests the real fields one
            # level deeper under `content` - unwrap that automatically so
            # `dynamic "ingress" { content { cidr_blocks = [...] } }`
            # produces the same shape as a plain `ingress { cidr_blocks = [...] }`.
            if labeled_m.group(1) == "dynamic" and isinstance(nested_body.get("content"), dict):
                nested_body = nested_body["content"]
            _merge_nested(body, block_name, nested_body)
            i += 1 + consumed
            continue

        # `tags {}` (empty) or `ingress { from_port = 80 }` (single
        # key=value pair) fully on one line. HCL has no statement
        # separator, so reliably splitting an inline body with MULTIPLE
        # key=value pairs on one line isn't attempted - only the empty and
        # single-pair cases are handled explicitly; anything denser falls
        # through to the depth-tracking fallback below (best-effort: drop
        # rather than guess wrong).
        inline_m = _NESTED_BLOCK_INLINE_RE.match(line)
        if inline_m:
            block_name = inline_m.group(1)
            inline_body_text = inline_m.group(2).strip()
            nested_body: Dict[str, Any] = {}
            if inline_body_text:
                parsed = _try_parse_kv(inline_body_text)
                if parsed:
                    nested_body[parsed[0]] = parsed[1]
            _merge_nested(body, block_name, nested_body)
            i += 1
            continue

        nested_m = _NESTED_BLOCK_HEADER_RE.match(line)
        if nested_m and stripped.endswith("{"):
            block_name = nested_m.group(1)
            nested_body, consumed = _parse_block_body(lines, i + 1)
            _merge_nested(body, block_name, nested_body)
            i += 1 + consumed
            continue

        # `cidr_blocks = [` with items on following lines up to a bare `]`.
        list_start_m = _KV_LIST_START_RE.match(line)
        if list_start_m:
            key = list_start_m.group(1)
            items: List[str] = []
            j = i + 1
            while j < n and lines[j].strip() != "]":
                items.extend(_LIST_ITEM_STRING_RE.findall(lines[j]))
                j += 1
            body[key] = items
            i = j + 1  # skip the closing ']' line too
            continue

        kv = _try_parse_kv(line)
        if kv:
            key, value = kv
            body[key] = value

        if "{" in stripped and not nested_m:
            depth += 1

        i += 1

    return body, i - start


def _try_parse_kv(line: str):
    m = _KV_STRING_RE.match(line)
    if m:
        return m.group(1), m.group(2)
    m = _KV_BOOL_RE.match(line)
    if m:
        return m.group(1), m.group(2).lower() == "true"
    m = _KV_NUMBER_RE.match(line)
    if m:
        num = m.group(2)
        return m.group(1), float(num) if "." in num else int(num)
    m = _KV_LIST_INLINE_RE.match(line)
    if m:
        items = _LIST_ITEM_STRING_RE.findall(m.group(2))
        return m.group(1), items
    return None


def parse_terraform_file(filename: str, content: str) -> Tuple[List[TerraformResource], bool]:
    """Dispatch to the correct parser based on filename suffix."""
    lower = filename.lower()
    if lower.endswith(".tf.json"):
        return parse_tf_json(content, filename)
    if lower.endswith(".tf"):
        return parse_tf_native(content, filename)
    return [], False
