"""
Parse source written for a newer Python than the one running the analysis.

Python 3.12 lets an f-string reuse its own quote inside a replacement field
(f'{row['name']}'), which older parsers reject. Such a string is rewritten as a
triple-quoted one, which older parsers accept and which keeps line numbers.
"""

from __future__ import annotations

import ast
import re

_PREFIX = re.compile(r"(?<![\w])([rRbBuUfF]{0,2})('''|\"\"\"|'|\")|#")


def _skip_string(source: str, start: int, quote: str) -> int:
    """Index just past the closing quote of a string whose body begins at `start`."""
    index = start
    while index < len(source):
        if source[index] == "\\":
            index += 2
        elif source.startswith(quote, index):
            return index + len(quote)
        elif len(quote) == 1 and source[index] == "\n":
            return index
        else:
            index += 1
    return index


def _scan_fstring(source: str, start: int, quote: str):
    """(index of the closing quote or None, whether a field reuses the quote)."""
    index, depth, reused = start, 0, False
    while index < len(source) and source[index] != "\n":
        char = source[index]
        if depth == 0:
            if char == "\\":
                index += 2
                continue
            if source.startswith(("{{", "}}"), index):
                index += 2
                continue
            if char == quote:
                return index, reused
            depth += char == "{"
        elif char in "'\"":
            reused = reused or char == quote
            index = _skip_string(source, index + 1, char)
            continue
        else:
            depth += (char in "{[(") - (char in "}])")
        index += 1
    return None, reused


def relax_fstrings(source: str) -> str:
    out, copied, position = [], 0, 0
    while True:
        match = _PREFIX.search(source, position)
        if match is None:
            break
        if match.group(0) == "#":
            end = source.find("\n", match.end())
            position = len(source) if end < 0 else end
            continue
        prefix, quote = match.group(1), match.group(2)
        if len(quote) == 3 or "f" not in prefix.lower():
            position = _skip_string(source, match.end(), quote)
            continue
        close, reused = _scan_fstring(source, match.end(), quote)
        if close is None:
            position = match.end()
            continue
        if reused:
            out += [source[copied:match.start(2)], quote * 3, source[match.end():close], quote * 3]
            copied = close + 1
        position = close + 1
    out.append(source[copied:])
    return "".join(out)


def parse_python(source: str) -> ast.Module:
    try:
        return ast.parse(source)
    except SyntaxError:
        relaxed = relax_fstrings(source)
        if relaxed == source:
            raise
        return ast.parse(relaxed)
