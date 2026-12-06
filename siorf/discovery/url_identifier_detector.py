"""
URL Identifier Detector - detects likely object-identifier segments in a
URL's path or query string.

Ports the same key-name/UUID heuristics api_inferencer.py::_is_identifier
already applies to JSON response fields (siorf/discovery/api_inferencer.py:145-176),
but operates on URL structure (path segments, query params) instead of
parsed response-body data - a different input shape that warrants its own
small module rather than overloading _is_identifier's (key, value) signature.
"""

import re
from dataclasses import dataclass
from typing import List, Optional
from urllib.parse import urlparse, parse_qs

_NUMERIC_ID = re.compile(r'^\d+$')
_UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.IGNORECASE)
# Mirrors api_inferencer.py:157-163's key-name patterns - for query params the
# *name* is also a signal (e.g. ?user_id=42), unlike a bare path segment which
# has no name and is judged on shape alone.
_ID_KEY_PATTERNS = [re.compile(p, re.IGNORECASE) for p in (r'^id$', r'^uuid$', r'^key$', r'^.*_id$', r'^.*Id$', r'^.*ID$')]


@dataclass
class URLIdentifier:
    location: str                  # "path" or "query"
    segment_index: Optional[int]   # path segment index, or None for query
    param_name: Optional[str]      # query key, or None for path
    value: str
    kind: str                      # "numeric" | "uuid"


def find_url_identifiers(url: str) -> List[URLIdentifier]:
    """Return every path segment or query value in `url` that looks like an
    object identifier (bare numeric segment/value, or a UUID)."""
    parsed = urlparse(url)
    found: List[URLIdentifier] = []

    for idx, segment in enumerate(parsed.path.split("/")):
        if not segment:
            continue
        if _NUMERIC_ID.match(segment):
            found.append(URLIdentifier("path", idx, None, segment, "numeric"))
        elif _UUID.match(segment):
            found.append(URLIdentifier("path", idx, None, segment, "uuid"))

    for key, values in parse_qs(parsed.query).items():
        if not values:
            continue
        value = values[0]
        key_looks_like_id = any(p.match(key) for p in _ID_KEY_PATTERNS)
        if _NUMERIC_ID.match(value) and key_looks_like_id:
            found.append(URLIdentifier("query", None, key, value, "numeric"))
        elif _UUID.match(value):
            found.append(URLIdentifier("query", None, key, value, "uuid"))

    return found


def replace_url_identifier(url: str, identifier: URLIdentifier, new_value: str) -> str:
    """Precise, position-aware substitution of exactly the identified
    segment/param - unlike a blind string .replace(), this cannot corrupt
    an unrelated occurrence of the same digits elsewhere in the URL (e.g. a
    "/v1/" version prefix)."""
    parsed = urlparse(url)
    if identifier.location == "path":
        segments = parsed.path.split("/")
        segments[identifier.segment_index] = new_value
        new_path = "/".join(segments)
        return parsed._replace(path=new_path).geturl()

    from urllib.parse import urlencode
    query_pairs = parse_qs(parsed.query, keep_blank_values=True)
    query_pairs[identifier.param_name] = [new_value]
    new_query = urlencode(query_pairs, doseq=True)
    return parsed._replace(query=new_query).geturl()
