"""Streaming XML reader for untrusted reports, built on the stdlib expat parser.

* Any ENTITY declaration and any external DTD identifier is rejected, so nothing is ever expanded
  or fetched. An internal DTD made only of ELEMENT/ATTLIST declarations (Burp) is accepted, and
  ATTLIST default values are not applied.
* Only one record element (for example one ``<issue>``) is held in memory at a time, with limits on
  its depth, node count and text size.
"""
from __future__ import annotations

from typing import Callable, Collection, Dict, List, Optional
from xml.etree.ElementTree import Element
from xml.parsers import expat

from ..models import ParseError

MAX_DEPTH = 64
MAX_RECORD_NODES = 20000
MAX_ELEMENT_TEXT = 64 * 1024
MAX_RECORD_TEXT = 2 * 1024 * 1024


class _RootFound(Exception):
    def __init__(self, tag: str) -> None:
        super().__init__(tag)
        self.tag = tag


def _hardened_parser() -> "expat.XMLParserType":
    parser = expat.ParserCreate()
    parser.specified_attributes = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def doctype(name, system_id, public_id, has_internal_subset):
        if system_id is not None or public_id is not None:
            raise ParseError("The XML refers to an external DTD, which is not allowed.")

    def entity(*_args):
        raise ParseError("The XML declares entities, which is not allowed.")

    def external(*_args):
        raise ParseError("The XML refers to an external entity, which is not allowed.")

    parser.StartDoctypeDeclHandler = doctype
    parser.EntityDeclHandler = entity
    parser.UnparsedEntityDeclHandler = entity
    parser.ExternalEntityRefHandler = external
    return parser


def _run(parser: "expat.XMLParserType", data: bytes) -> None:
    try:
        parser.Parse(data, True)
    except (ParseError, _RootFound):
        raise
    except expat.ExpatError as exc:
        raise ParseError(f"The file is not well-formed XML (line {exc.lineno}, column {exc.offset}).") from None
    except (LookupError, ValueError):
        raise ParseError("The XML uses a text encoding that is not supported.") from None


def root_tag(data: bytes) -> str:
    """Name of the document element, after the DTD checks."""
    parser = _hardened_parser()

    def start(tag, _attrs):
        raise _RootFound(tag)

    parser.StartElementHandler = start
    try:
        _run(parser, data)
    except _RootFound as found:
        return found.tag
    raise ParseError("The XML has no root element.")


def stream_records(
    data: bytes,
    *,
    root: str,
    record_tags: Collection[str],
    on_record: Callable[[Element], None],
    on_open: Optional[Callable[[str, Dict[str, str]], None]] = None,
    on_oversize: Callable[[str], None],
) -> None:
    """Call ``on_record`` for each complete record element, ``on_open`` for the other elements."""
    parser = _hardened_parser()
    stack: List[Element] = []          # open elements of the current record
    texts: List[List[str]] = []        # text chunks, parallel to ``stack``
    sizes: List[int] = []
    state = {"depth": 0, "nodes": 0, "text": 0, "oversize": False}

    def start(tag, attrs):
        state["depth"] += 1
        if state["depth"] > MAX_DEPTH:
            raise ParseError("The XML is nested too deeply.")
        if state["depth"] == 1 and tag != root:
            raise ParseError(f"Expected an XML document with a <{root}> root element.")
        if stack:
            state["nodes"] += 1
            if state["nodes"] > MAX_RECORD_NODES:
                state["oversize"] = True
        elif tag in record_tags:
            state.update(nodes=1, text=0, oversize=False)
        else:
            if on_open is not None:
                on_open(tag, attrs)
            return
        element = Element(tag, attrs if not state["oversize"] else {})
        if stack and not state["oversize"]:
            stack[-1].append(element)
        stack.append(element)
        texts.append([])
        sizes.append(0)

    def characters(chunk):
        if not stack or state["oversize"]:
            return
        room = min(MAX_ELEMENT_TEXT - sizes[-1], MAX_RECORD_TEXT - state["text"])
        if room <= 0:
            return
        chunk = chunk[:room]
        texts[-1].append(chunk)
        sizes[-1] += len(chunk)
        state["text"] += len(chunk)

    def end(_tag):
        state["depth"] -= 1
        if not stack:
            return
        element = stack.pop()
        element.text = "".join(texts.pop())
        sizes.pop()
        if not stack:
            if state["oversize"]:
                on_oversize(element.tag)
            else:
                on_record(element)

    parser.buffer_text = True
    parser.StartElementHandler = start
    parser.CharacterDataHandler = characters
    parser.EndElementHandler = end
    _run(parser, data)
