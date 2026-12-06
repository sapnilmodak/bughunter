"""KQL (Kusto Query Language, used by Microsoft Sentinel / Log Analytics / Defender advanced hunting) syntax/compatibility validation.

SYNTAX AND FIELD-COMPATIBILITY CHECKING ONLY -- see the package docstring in `siorf.purpleops.querylang._common`. The live Sentinel adapter in this platform
(`siorf.purpleops.connectors.adapters.MicrosoftSentinelAdapter`) sends a fixed, server-built KQL string and never executes caller-supplied KQL; this validator is for checking a detection
rule's KQL text before it is saved, never for running it."""
from __future__ import annotations

import re
from typing import Any, Dict, Optional, Set

from ._common import check_balance, check_length, result, split_top_level, strip_quoted

OPERATORS = {
    "where", "summarize", "project", "project-away", "project-rename", "project-keep", "project-reorder", "extend", "join", "union", "order", "sort", "top", "top-nested",
    "limit", "take", "distinct", "count", "render", "parse", "parse-where", "parse-kv", "mv-expand", "mv-apply", "evaluate", "as", "print", "datatable", "materialize",
    "lookup", "make-series", "range", "reduce", "sample", "sample-distinct", "search", "scan", "invoke", "fork", "facet", "find", "getschema", "externaldata", "serialize", "bag-unpack",
}
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_TABLE = re.compile(rf"^\s*(let\s+{_IDENT}\s*=.*?;\s*)*({_IDENT}|\['[^']+'\])", re.S)
_FIELD_CMP = re.compile(r"\b([A-Za-z_][A-Za-z0-9_.]{0,119})\s*(==|!=|<=|>=|<|>|=~|!~)")
_BY = re.compile(r"(?i)\bby\s+([A-Za-z0-9_.,\s]+)")
_PROJECT = re.compile(r"(?i)^\s*(project|project-away|project-keep|extend|summarize|order\s+by|sort\s+by)\s+(.+)$")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def _extract_fields(stage: str) -> Set[str]:
    out: Set[str] = set()
    text = strip_quoted(stage)
    for m in _FIELD_CMP.finditer(text):
        out.add(m.group(1))
    for m in _BY.finditer(text):
        out.update(f.strip().split("=")[0].strip() for f in m.group(1).split(",") if f.strip())
    pm = _PROJECT.match(text)
    if pm:
        for part in pm.group(2).split(","):
            name = part.split("=")[0].strip()
            if name:
                out.add(name)
    return {f for f in out if _NAME.match(f)}


def validate(query: str, schema: Optional[Any] = None) -> Dict[str, Any]:
    """A KQL tabular expression: optional `let` bindings, then a table reference, then zero or more `| <operator> ...` pipe stages. Checks: non-empty, bounded length, balanced
    quotes/brackets, the expression starts with an identifier (a table name) or a `let` chain ending in one, and every pipe stage starts with a recognised KQL operator. When `schema` is
    given, fields referenced in comparisons and in `by`/`project`/`project-away`/`project-keep`/`extend`/`summarize`/`order by` clauses that are not in it are reported in `unknown_fields`."""
    err = check_length(query)
    if err:
        return result(False, [err])
    bad = check_balance(query)
    if bad:
        return result(False, [bad])
    stages = split_top_level(query, "|")
    errors = []
    head = stages[0].strip()
    if not _TABLE.match(head):
        errors.append("the query must start with a table name (after any 'let' bindings)")
    fields = _extract_fields(head)
    for i, stage in enumerate(stages[1:], 1):
        s = stage.strip()
        if not s:
            errors.append(f"stage {i + 1} is empty")
            continue
        m = re.match(r"^([a-z][a-z-]*)", s, re.I)
        op = m.group(1).lower() if m else ""
        if not op or op not in OPERATORS:
            errors.append(f"stage {i + 1}: unknown KQL operator '{op or s[:20]}'")
        fields |= _extract_fields(s)
    return result(not errors, errors, fields, schema)
