"""Shared tokenizing helpers for the SIEM detection query validators in this package.

Every module in `siorf.purpleops.querylang` checks SYNTAX and FIELD-COMPATIBILITY only. None of them execute a query against a live backend: the only query path in this platform that actually
runs anything is the OpenSearch/Elasticsearch `query_string`/ES|QL/EQL execution in `siorf.purpleops.connectors.adapters`, and only against a connector configured for one of those two products.
A query that "parses" or "is compatible with declared fields" here has never been run; it has only been read."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

MAX_QUERY = 20_000
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")


def result(valid: bool, errors: Optional[Sequence[str]] = None, fields: Optional[Sequence[str]] = None, schema: Optional[Any] = None) -> Dict[str, Any]:
    """The uniform shape every validate() returns. `unknown_fields` and `compatible` are only meaningful when a schema was supplied (`compatible` is then True iff valid and nothing is unknown)."""
    errors = list(errors or [])
    fields = sorted(set(fields or []))
    schema_set = schema_fields(schema) if schema is not None else None
    unknown = sorted(f for f in fields if schema_set is not None and f not in schema_set) if schema_set is not None else []
    return {"valid": valid, "errors": errors[:50], "fields": fields, "unknown_fields": unknown, "compatible": valid and not unknown}


def schema_fields(schema: Any) -> Set[str]:
    """A schema is a list of field names, or a dict whose keys are field names (e.g. a connector's `fields()` result `{"available": {...}, "missing": [...]}` style payload)."""
    if schema is None:
        return set()
    if isinstance(schema, dict):
        if "available" in schema and isinstance(schema["available"], dict):
            return set(schema["available"])
        return set(schema)
    if isinstance(schema, (list, tuple, set)):
        return {str(x) for x in schema}
    return set()


def check_balance(text: str) -> Optional[str]:
    """Quotes (single/double/backtick) and the three bracket kinds, outside of quotes. Returns an error message, or None if balanced."""
    pairs = {")": "(", "]": "[", "}": "{"}
    opens = set(pairs.values())
    stack: List[str] = []
    quote: Optional[str] = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote != "`":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in ("'", '"', "`"):
            quote = c
        elif c in opens:
            stack.append(c)
        elif c in pairs:
            if not stack or stack[-1] != pairs[c]:
                return f"unmatched '{c}'"
            stack.pop()
        i += 1
    if quote:
        return f"unterminated {quote!r} string"
    if stack:
        return f"unmatched '{stack[-1]}'"
    return None


def split_top_level(text: str, sep: str = "|") -> List[str]:
    """Split on `sep` characters that are not inside quotes or brackets (so a `|` inside a quoted string or a sub-expression does not start a new pipe stage)."""
    pairs_close = {"(": ")", "[": "]", "{": "}"}
    out: List[str] = []
    buf: List[str] = []
    stack: List[str] = []
    quote: Optional[str] = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote != "`" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in ("'", '"', "`"):
            quote = c
            buf.append(c)
        elif c in pairs_close:
            stack.append(pairs_close[c])
            buf.append(c)
        elif stack and c == stack[-1]:
            stack.pop()
            buf.append(c)
        elif not stack and c == sep:
            out.append("".join(buf))
            buf = []
        else:
            buf.append(c)
        i += 1
    out.append("".join(buf))
    return out


def strip_quoted(text: str) -> str:
    """Quoted string contents replaced with spaces, so a keyword or field regex match never fires inside a literal."""
    out: List[str] = []
    quote: Optional[str] = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote != "`" and i + 1 < len(text):
                out.append("  ")
                i += 2
                continue
            if c == quote:
                quote = None
                out.append(" ")
            else:
                out.append(" ")
        elif c in ("'", '"', "`"):
            quote = c
            out.append(" ")
        else:
            out.append(c)
        i += 1
    return "".join(out)


def check_length(query: str) -> Optional[str]:
    if not query or not query.strip():
        return "the query is empty"
    if len(query) > MAX_QUERY:
        return f"the query is longer than {MAX_QUERY} characters"
    return None
