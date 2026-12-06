"""
Network Security Config: reads the file the manifest actually references and
reports attribute *values*, not the mere presence of attribute names.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from siorf.android_intel.arsc import ResourceTable
from siorf.android_intel.axml import AXMLError, Attribute, Element, TYPE_INT_BOOLEAN, parse_axml
from siorf.android_intel.safezip import ArchiveError, SafeApk


def _boolean(attribute: Optional[Attribute]) -> Optional[bool]:
    if attribute is None:
        return None
    if attribute.value_type == TYPE_INT_BOOLEAN:
        return bool(attribute.data)
    text = (attribute.string or "").lower()
    return text == "true" if text in ("true", "false") else None


def analyze_network_security(
    apk: SafeApk, reference: Optional[str], resources: Optional[ResourceTable],
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "reference": reference, "status": "not_configured", "file": None,
        "base_cleartext_permitted": None, "cleartext_domains": [], "pinned_domains": [],
        "user_certificates_trusted": [], "detail": "",
    }
    if not reference:
        return result
    result["status"] = "unresolved"
    if not (reference.startswith("@0x") and resources):
        result["detail"] = "The config reference could not be resolved to a file."
        return result
    outcome = resources.resolve(int(reference[1:], 16))
    if not outcome.resolved or not isinstance(outcome.value, str):
        result["detail"] = outcome.reason or "The config resource is not a file path."
        return result
    result["file"] = outcome.value
    try:
        root = parse_axml(apk.read(outcome.value, 2 * 1024 * 1024))
    except (ArchiveError, AXMLError) as exc:
        result["detail"] = str(exc)
        return result

    def visit(element: Element, names: List[str]) -> None:
        own = [node.text.strip() for node in element.findall("domain") if node.text.strip()]
        names = own or names
        cleartext = _boolean(element.attr("cleartextTrafficPermitted", android=False))
        if element.name == "base-config" and cleartext is not None:
            result["base_cleartext_permitted"] = cleartext
        if element.name == "domain-config" and cleartext:
            result["cleartext_domains"].append({"line": element.line, "domains": names})
        if element.findall("pin-set"):
            result["pinned_domains"].append({"line": element.line, "domains": names})
        for anchors in element.findall("trust-anchors"):
            for certificate in anchors.findall("certificates"):
                source = certificate.attr("src", android=False)
                if source is not None and source.string == "user" and element.name != "debug-overrides":
                    result["user_certificates_trusted"].append(
                        {"line": certificate.line, "scope": element.name})
        for child in element.children:
            visit(child, names)

    visit(root, [])
    result["status"] = "analyzed"
    return result
