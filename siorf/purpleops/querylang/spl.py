"""SPL (Splunk Search Processing Language) syntax/compatibility validation.

SYNTAX AND FIELD-COMPATIBILITY CHECKING ONLY -- see the package docstring in `siorf.purpleops.querylang._common`. This module never sends a query to Splunk and does not know whether the query
would actually run, only whether it is well-formed SPL built from pipe stages this module recognises. The platform's live Splunk adapter
(`siorf.purpleops.connectors.adapters.SplunkAdapter`) never executes caller-supplied SPL at all (see its docstring); this validator exists purely to catch broken or field-incompatible
detection-rule queries before an analyst saves them."""
from __future__ import annotations

import re
from typing import Any, Dict, Optional, Set

from ._common import check_balance, check_length, result, split_top_level, strip_quoted

COMMANDS = {
    "search", "stats", "where", "table", "fields", "eval", "sort", "dedup", "rename", "rex", "lookup", "join", "transaction", "timechart", "top", "rare", "head", "tail",
    "streamstats", "eventstats", "bin", "chart", "convert", "fillnull", "append", "appendcols", "appendpipe", "multisearch", "mstats", "tstats", "inputlookup", "outputlookup",
    "regex", "replace", "transpose", "fieldsummary", "addinfo", "format", "foreach", "map", "mvexpand", "makemv", "nomv", "spath", "xmlkv", "kv", "collect", "outputcsv",
    "inputcsv", "geostats", "cluster", "anomalies", "iplocation", "reverse", "rtorder", "gauge", "highlight", "loadjob", "savedsearch", "script", "set", "union", "diff",
    "typer", "predict", "trendline", "audit", "datamodel", "pivot", "from", "delete", "metadata", "gentimes", "sendemail", "sistats", "sitimechart", "sichart",
}
_FIELD_EQ = re.compile(r"\b([A-Za-z_][A-Za-z0-9_.]{0,119})\s*=(?!=)")
_BY = re.compile(r"(?i)\bby\s+([A-Za-z0-9_.,\s]+)")
_FIELDS_CMD = re.compile(r"(?i)^\s*fields\s+[+-]?\s*(.+)$")
_TABLE_CMD = re.compile(r"(?i)^\s*table\s+(.+)$")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def _extract_fields(stage: str) -> Set[str]:
    out: Set[str] = set()
    text = strip_quoted(stage)
    for m in _FIELD_EQ.finditer(text):
        out.add(m.group(1))
    for m in _BY.finditer(text):
        out.update(f.strip() for f in m.group(1).split(",") if f.strip())
    fm = _FIELDS_CMD.match(text) or _TABLE_CMD.match(text)
    if fm:
        out.update(f.strip() for f in re.split(r"[,\s]+", fm.group(1).strip()) if f.strip())
    return {f for f in out if _NAME.match(f)}


def validate(query: str, schema: Optional[Any] = None) -> Dict[str, Any]:
    """Tokenizes `query` into pipe-separated SPL stages. The first stage is the implicit `search` (free text / `field=value` terms, not required to start with a command name); every later
    stage must begin with a known SPL command. Checks: non-empty, bounded length, balanced quotes/brackets, no empty stage, every piped command recognised. When `schema` (a field list, or
    a connector `fields()` payload) is given, field names referenced via `field=value`, `by ...`, `fields ...` and `table ...` that are not in it are reported in `unknown_fields` -- this
    never makes the query itself invalid, it only flags a compatibility gap."""
    err = check_length(query)
    if err:
        return result(False, [err])
    bad = check_balance(query)
    if bad:
        return result(False, [bad])
    stages = split_top_level(query, "|")
    errors = []
    fields: Set[str] = set()
    for i, stage in enumerate(stages):
        s = stage.strip()
        if not s:
            errors.append(f"stage {i + 1} is empty")
            continue
        if i > 0:
            head = re.match(r"^([A-Za-z][A-Za-z0-9]*)", s)
            cmd = head.group(1).lower() if head else ""
            if not cmd or cmd not in COMMANDS:
                errors.append(f"stage {i + 1}: unknown SPL command '{cmd or s[:20]}'")
        fields |= _extract_fields(s)
    return result(not errors, errors, fields, schema)
