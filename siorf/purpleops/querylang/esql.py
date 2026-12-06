"""ES|QL (Elasticsearch Query Language) syntax/compatibility validation.

SYNTAX AND FIELD-COMPATIBILITY CHECKING ONLY -- see the package docstring in `siorf.purpleops.querylang._common`. The only place in this platform that actually executes ES|QL is
`siorf.purpleops.connectors.adapters.ElasticsearchAdapter`, and only against a connector configured for Elasticsearch, with the query additionally restricted at that layer to the
connector's own configured index (see `ElasticsearchAdapter._esql`). This module checks general ES|QL syntax only; it has no index to restrict to and never executes anything."""
from __future__ import annotations

import re
from typing import Any, Dict, Optional, Set

from ._common import check_balance, check_length, result, split_top_level, strip_quoted

SOURCE_COMMANDS = {"from", "row", "show"}
PIPE_COMMANDS = {
    "eval", "where", "limit", "sort", "stats", "keep", "drop", "rename", "dissect", "grok", "enrich", "mv_expand", "lookup", "completion", "change_point", "fork",
    "inlinestats", "rrf", "sample",
}
_FIELD_CMP = re.compile(r"\b([A-Za-z_@][A-Za-z0-9_.@]{0,119})\s*(==|!=|<=|>=|<|>)")
_CLAUSE = re.compile(r"(?i)^\s*(keep|drop|sort|rename|stats|eval)\s+(.+)$")
_NAME = re.compile(r"^[A-Za-z_@][A-Za-z0-9_.@]*$")


def _extract_fields(stage: str) -> Set[str]:
    out: Set[str] = set()
    text = strip_quoted(stage)
    for m in _FIELD_CMP.finditer(text):
        out.add(m.group(1))
    cm = _CLAUSE.match(text)
    if cm:
        for part in cm.group(2).split(","):
            name = re.split(r"(?i)\s+as\s+|=", part.strip())[0].strip()
            name = re.sub(r"(?i)\s+(asc|desc)$", "", name).strip()
            if name:
                out.add(name)
    return {f for f in out if _NAME.match(f)}


def validate(query: str, schema: Optional[Any] = None) -> Dict[str, Any]:
    """An ES|QL pipeline: a source command (`FROM`/`ROW`/`SHOW`) followed by zero or more `| <command> ...` stages. Checks: non-empty, bounded length, balanced quotes/brackets, no
    comments (this validator does not attempt comment parsing), the first stage is a recognised source command, and every later stage starts with a recognised ES|QL processing command.
    When `schema` is given, fields named in comparisons and in `KEEP`/`DROP`/`SORT`/`RENAME`/`STATS`/`EVAL` clauses that are not in it are reported in `unknown_fields`."""
    err = check_length(query)
    if err:
        return result(False, [err])
    bad = check_balance(query)
    if bad:
        return result(False, [bad])
    if re.search(r"/\*|//", strip_quoted(query)):
        return result(False, ["comments are not supported by this validator"])
    stages = split_top_level(query, "|")
    errors = []
    head = stages[0].strip()
    m = re.match(r"^([A-Za-z]+)", head)
    if not m or m.group(1).lower() not in SOURCE_COMMANDS:
        errors.append("the query must start with FROM, ROW or SHOW")
    fields: Set[str] = set()
    for i, stage in enumerate(stages[1:], 1):
        s = stage.strip()
        if not s:
            errors.append(f"stage {i + 1} is empty")
            continue
        cm = re.match(r"^([A-Za-z_]+)", s)
        cmd = cm.group(1).lower() if cm else ""
        if not cmd or cmd not in PIPE_COMMANDS:
            errors.append(f"stage {i + 1}: unknown ES|QL command '{cmd or s[:20]}'")
        fields |= _extract_fields(s)
    return result(not errors, errors, fields, schema)
