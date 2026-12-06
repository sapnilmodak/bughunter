"""EQL (Event Query Language, used for Elasticsearch/Endgame detections) syntax/compatibility validation.

SYNTAX AND FIELD-COMPATIBILITY CHECKING ONLY -- see the package docstring in `siorf.purpleops.querylang._common`. The only place in this platform that actually executes EQL is
`siorf.purpleops.connectors.adapters.ElasticsearchAdapter._run` (`POST /{index}/_eql/search`), against a connector configured for Elasticsearch. This module checks EQL syntax only and
never sends anything anywhere."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

from ._common import check_balance, check_length, result, strip_quoted

_EVENT = re.compile(r"(?is)^\s*(any|[A-Za-z_][A-Za-z0-9_-]*)\s+where\s+(.+)$")
_SEQUENCE = re.compile(r"(?is)^\s*sequence\b(.*)$")
_SAMPLE = re.compile(r"(?is)^\s*sample\b(.*)$")
_JOIN = re.compile(r"(?is)^\s*join\b(.*)$")
_BRACKET = re.compile(r"\[(.*?)\]", re.S)
_FIELD_CMP = re.compile(r"\b([A-Za-z_][A-Za-z0-9_.]{0,119})\s*(==|!=|<=|>=|<|>|:|\blike\b|\bin\b)", re.I)
_BY = re.compile(r"(?i)\bby\s+([A-Za-z0-9_.,\s]+?)(?:\swith\b|$)")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def _fields_of(condition: str) -> Set[str]:
    text = strip_quoted(condition)
    return {m.group(1) for m in _FIELD_CMP.finditer(text) if _NAME.match(m.group(1))}


def _check_event_query(expr: str, errors: List[str], fields: Set[str], label: str) -> None:
    m = _EVENT.match(expr.strip())
    if not m:
        errors.append(f"{label}: expected '<event_category|any> where <condition>'")
        return
    fields.update(_fields_of(m.group(2)))


def validate(query: str, schema: Optional[Any] = None) -> Dict[str, Any]:
    """Recognises the EQL shapes: a single event query (`<category|any> where <condition>`), and `sequence`/`join`/`sample` with `[ <event query> ]` blocks (optionally `by <fields>`,
    `with maxspan=...`, and a trailing `until [ <event query> ]` for `sequence`). Checks: non-empty, bounded length, balanced quotes/brackets, and that every event query found (bare, or
    one per `[ ... ]` block) matches `<category> where <condition>`; a `sequence` needs at least two blocks. When `schema` is given, fields referenced in conditions and in a `by` clause
    that are not in it are reported in `unknown_fields`."""
    err = check_length(query)
    if err:
        return result(False, [err])
    bad = check_balance(query)
    if bad:
        return result(False, [bad])
    q = query.strip()
    errors: List[str] = []
    fields: Set[str] = set()
    is_sequence = bool(_SEQUENCE.match(q))
    m = _SEQUENCE.match(q) or _JOIN.match(q) or _SAMPLE.match(q)
    if m:
        rest = m.group(1)
        until_m = re.search(r"(?is)\buntil\s*\[(.*?)\]\s*$", rest)
        main = rest[: until_m.start()] if until_m else rest
        by = _BY.search(strip_quoted(main))
        if by:
            fields.update(f.strip() for f in by.group(1).split(",") if f.strip())
        blocks = _BRACKET.findall(main)
        if not blocks:
            errors.append("a sequence/join/sample needs at least one '[ ... ]' event query")
        elif is_sequence and len(blocks) < 2:
            errors.append("a sequence needs at least two '[ ... ]' event queries")
        for i, b in enumerate(blocks, 1):
            _check_event_query(b, errors, fields, f"event query {i}")
        if until_m:
            _check_event_query(until_m.group(1), errors, fields, "until clause")
    else:
        _check_event_query(q, errors, fields, "query")
    return result(not errors, errors, fields, schema)
