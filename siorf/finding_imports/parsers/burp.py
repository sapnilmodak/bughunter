"""Burp Suite XML issue export."""
from __future__ import annotations

import base64
import binascii
from typing import Optional
from xml.etree.ElementTree import Element

from ..models import ParseResult
from ._common import (
    Collector, find_cves, find_cwes, join_text, redact_headers, severity_from_word, strip_html,
)
from ._xml import stream_records

ROOT = "issues"
_MESSAGE_CHARS = 950       # request and response share the snippet limit


def parse(data: bytes) -> ParseResult:
    collector = Collector("burp", "Burp Suite")
    counter = {"issues": 0}

    def on_record(element: Element) -> None:
        counter["issues"] += 1
        if collector.full:
            collector.overflow()
            return
        try:
            _issue(collector, element, counter["issues"])
        except Exception:
            collector.skip(f"Issue {counter['issues']} could not be read.")

    stream_records(
        data,
        root=ROOT,
        record_tags=("issue",),
        on_record=on_record,
        on_oversize=lambda tag: collector.skip(f"An oversized <{tag}> element was skipped."),
    )
    return collector.finish()


def _message_text(element: Optional[Element]) -> Optional[str]:
    """Start of a request or response; None when the base64 content is invalid."""
    if element is None or not element.text:
        return ""
    raw = element.text
    if element.get("base64", "").lower() != "true":
        return raw[:_MESSAGE_CHARS]
    compact = "".join(raw[:_MESSAGE_CHARS * 8].split())[:_MESSAGE_CHARS * 4]
    compact = compact[: len(compact) - len(compact) % 4]
    if not compact:
        return None
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        return None
    # Not truncated here: headers are redacted on the full excerpt before the final cap.
    return decoded.decode("utf-8", "replace")


def _issue(collector: Collector, issue: Element, number: int) -> None:
    def value(name: str) -> str:
        return (issue.findtext(name) or "").strip()

    raw_severity = value("severity")
    if raw_severity.lower() == "false positive":
        collector.ignore("issues marked as false positive")
        return
    host = value("host")
    path = value("path")
    target = host
    if host and path:
        if path.lower().startswith(("http://", "https://")):
            target = path
        else:
            target = host.rstrip("/") + "/" + path.lstrip("/")
    kind = "url" if "://" in target else "host"

    parts = []
    exchange = issue.find("requestresponse")
    if exchange is not None:
        for tag, label in (("request", "Request"), ("response", "Response")):
            message = _message_text(exchange.find(tag))
            if message is None:
                collector.warn(f"Issue {number}: the {tag} is not valid base64 and was left out.")
            elif message:
                parts.append(f"{label}:\n{redact_headers(message)[:_MESSAGE_CHARS]}")

    classifications = value("vulnerabilityClassifications")
    collector.add(
        title=value("name"),
        severity=severity_from_word(raw_severity),
        target=target,
        target_kind=kind,
        rule_id=value("type"),
        description=join_text(strip_html(value("issueDetail")), strip_html(value("issueBackground"))),
        remediation=join_text(
            strip_html(value("remediationDetail")), strip_html(value("remediationBackground"))
        ),
        cves=find_cves(classifications),
        cwes=find_cwes(classifications),
        location=value("location"),
        evidence="\n\n".join(parts),
    )
