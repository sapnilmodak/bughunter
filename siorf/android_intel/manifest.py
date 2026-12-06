"""
Canonical Android manifest model - the one place both Mobile Analysis and
Binary Analysis get manifest facts from.

Effective export state and permission guards follow AOSP 15
(com/android/internal/pm/pkg/component/Parsed*Utils.java):

* activity / receiver / service: explicit android:exported wins; otherwise
  exported exactly when the element has an intent-filter. Their permission is
  their own, else <application android:permission>.
* activity-alias: same export rule, but the permission is the alias's own only -
  it inherits neither the target's nor the application's.
* provider: explicit wins; otherwise exported only when targetSdk < 17.
  read/write permission = own read/write, else own permission, else application.

A value that cannot be resolved is reported as unknown (None), never guessed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from siorf.android_intel import permissions as permission_db
from siorf.android_intel.arsc import ResourceTable
from siorf.android_intel.axml import (
    Attribute, Element, TYPE_INT_BOOLEAN, TYPE_INT_DEC, TYPE_INT_HEX, TYPE_NULL, TYPE_STRING,
)

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
_PROTECTION_BASE = {0: "normal", 1: "dangerous", 2: "signature", 3: "signature", 4: "internal"}
_LIBRARY_PREFIXES = (
    "androidx.", "android.support.", "com.google.android.", "com.google.firebase.",
    "com.facebook.", "io.flutter.", "com.squareup.", "com.onesignal.", "com.appsflyer.",
)


class ManifestError(ValueError):
    """The document decoded, but is not a usable Android manifest."""


@dataclass
class Flag:
    """A boolean setting with where it came from."""

    value: Optional[bool]
    source: str  # explicit | default | unresolved
    detail: str = ""


@dataclass
class Guard:
    """Who can pass the permission check in front of an access path."""

    permission: Optional[str]
    source: str  # component | application | none
    # none | weak | strong | unverified
    strength: str
    detail: str


@dataclass
class Component:
    type: str
    name: str
    line: int
    declared_exported: Optional[bool]
    exported: Optional[bool]  # None = could not be determined
    export_reason: str
    enabled: Flag
    guard: Guard
    read_guard: Optional[Guard] = None
    write_guard: Optional[Guard] = None
    grant_uri_permissions: bool = False
    grant_uri_patterns: List[Dict[str, str]] = field(default_factory=list)
    path_permissions: List[Dict[str, str]] = field(default_factory=list)
    authorities: List[str] = field(default_factory=list)
    target_activity: Optional[str] = None
    intent_filters: List[Dict[str, Any]] = field(default_factory=list)
    launcher: bool = False
    browsable: bool = False
    owner: str = "other"  # app | library | other
    issues: List[str] = field(default_factory=list)


@dataclass
class Manifest:
    package: str
    version_name: Optional[str]
    version_code: Optional[int]
    min_sdk: Optional[int]
    target_sdk: Optional[int]
    compile_sdk: Optional[int]
    application: Dict[str, Any]
    uses_permissions: List[Dict[str, Any]]
    declared_permissions: Dict[str, str]
    components: List[Component]
    uses_libraries: List[str]
    queries_packages: List[str]
    unresolved: List[str]
    element_tree: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class _Reader:
    """Typed attribute access with resource resolution and a trail of failures."""

    def __init__(self, resources: Optional[ResourceTable]) -> None:
        self.resources = resources
        self.unresolved: List[str] = []

    def _resolve(self, attribute: Attribute, where: str) -> Any:
        if not attribute.is_reference:
            return None
        if self.resources is None:
            self.unresolved.append(f"{where}: {attribute.raw} (no readable resources.arsc)")
            return None
        outcome = self.resources.resolve(attribute.data)
        if not outcome.resolved:
            self.unresolved.append(f"{where}: {outcome.reason}")
            return None
        if outcome.config_dependent:
            self.unresolved.append(f"{where}: {outcome.reason}")
        return outcome

    def string(self, element: Element, name: str, android: bool = True) -> Optional[str]:
        attribute = element.attr(name, android)
        if attribute is None or attribute.value_type == TYPE_NULL:
            return None
        if attribute.value_type == TYPE_STRING:
            return attribute.string or ""
        if attribute.is_reference:
            outcome = self._resolve(attribute, f"<{element.name}> {name}")
            if outcome is None:
                return None
            return outcome.value if isinstance(outcome.value, str) else str(outcome.value)
        return attribute.raw

    def integer(self, element: Element, name: str, android: bool = True) -> Optional[int]:
        attribute = element.attr(name, android)
        if attribute is None:
            return None
        if attribute.value_type in (TYPE_INT_DEC, TYPE_INT_HEX):
            return attribute.data
        text = self.string(element, name, android)
        return int(text) if text and text.isdigit() else None

    def flag(self, element: Element, name: str, default: bool, detail: str = "") -> Flag:
        attribute = element.attr(name)
        if attribute is None:
            return Flag(default, "default", detail)
        if attribute.value_type in (TYPE_INT_BOOLEAN, TYPE_INT_DEC, TYPE_INT_HEX):
            return Flag(bool(attribute.data), "explicit", f"android:{name}={attribute.raw}")
        if attribute.value_type == TYPE_STRING and (attribute.string or "").lower() in ("true", "false"):
            return Flag(attribute.string.lower() == "true", "explicit", f"android:{name}={attribute.string}")
        if attribute.is_reference:
            outcome = self._resolve(attribute, f"<{element.name}> {name}")
            if outcome is not None and isinstance(outcome.value, bool):
                if outcome.config_dependent:
                    return Flag(None, "unresolved", outcome.reason)
                return Flag(outcome.value, "explicit", f"android:{name}={attribute.raw} -> {outcome.value}")
        return Flag(None, "unresolved", f"android:{name}={attribute.raw} could not be resolved")


def _class_name(package: str, name: str) -> str:
    if name.startswith("."):
        return package + name
    return name if "." in name else f"{package}.{name}"


def _owner(package: str, name: str) -> str:
    if name.startswith(package + "."):
        return "app"
    return "library" if name.startswith(_LIBRARY_PREFIXES) else "other"


def evaluate_guard(
    permission: Optional[str], source: str, declared: Dict[str, str], target_sdk: Optional[int],
) -> Guard:
    if not permission:
        return Guard(None, "none", "none", "No permission is required.")
    info = permission_db.lookup(permission, target_sdk)
    if info:
        level, origin = info["protection_level"], "Android platform"
    elif permission in declared:
        level, origin = declared[permission], "this app"
    else:
        return Guard(
            permission, source, "unverified",
            f"'{permission}' is defined neither by Android nor by this app. Its protection level "
            "depends on whichever installed app defines it.",
        )
    if level in ("signature", "internal"):
        return Guard(permission, source, "strong",
                     f"'{permission}' is {level}-level ({origin}): ordinary third-party apps cannot hold it.")
    if level in ("normal", "dangerous"):
        how = "granted automatically at install" if level == "normal" else "grantable by the user"
        return Guard(permission, source, "weak",
                     f"'{permission}' is {level}-level ({origin}): any app can request it; it is {how}.")
    return Guard(permission, source, "unverified", f"'{permission}' has unrecognised protection level '{level}'.")


def _intent_filters(reader: _Reader, element: Element) -> List[Dict[str, Any]]:
    filters = []
    for node in element.findall("intent-filter"):
        data = []
        for item in node.findall("data"):
            entry = {}
            for key in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern",
                        "pathSuffix", "pathAdvancedPattern", "mimeType"):
                value = reader.string(item, key)
                if value is not None:
                    entry[key] = value
            if entry:
                data.append(entry)
        auto_verify = reader.flag(node, "autoVerify", False)
        filters.append({
            "line": node.line,
            "actions": [v for v in (reader.string(a, "name") for a in node.findall("action")) if v],
            "categories": [v for v in (reader.string(c, "name") for c in node.findall("category")) if v],
            "data": data,
            "auto_verify": bool(auto_verify.value),
        })
    return filters


def _patterns(reader: _Reader, element: Element, tag: str, keys: "tuple[str, ...]") -> List[Dict[str, str]]:
    results = []
    for node in element.findall(tag):
        entry = {key: value for key in keys if (value := reader.string(node, key)) is not None}
        results.append(entry)
    return results


_PATH_KEYS = ("path", "pathPrefix", "pathPattern", "pathSuffix", "pathAdvancedPattern")


def _component(
    reader: _Reader, element: Element, package: str, target_sdk: Optional[int],
    min_sdk: Optional[int], application_permission: Optional[str], declared: Dict[str, str],
) -> Optional[Component]:
    kind = element.name
    raw_name = reader.string(element, "name")
    if not raw_name:
        reader.unresolved.append(f"<{kind}> at line {element.line} has no readable android:name")
        return None
    name = _class_name(package, raw_name)
    filters = _intent_filters(reader, element)
    issues: List[str] = []

    explicit = element.attr("exported")
    declared_exported: Optional[bool] = None
    exported: Optional[bool]
    if explicit is not None:
        flag = reader.flag(element, "exported", False)
        declared_exported = exported = flag.value
        reason = (f"Explicit {flag.detail}." if flag.value is not None
                  else f"Declared, but unresolved: {flag.detail}.")
    elif kind == "provider":
        if target_sdk is None:
            exported, reason = None, "No android:exported and targetSdkVersion is unknown."
        else:
            exported = target_sdk < 17
            reason = f"No android:exported; provider default for targetSdk {target_sdk} is {str(exported).lower()}."
            if not exported and (min_sdk or 1) < 17:
                issues.append("Android 4.1 and older (API < 17) devices may still treat this provider as exported.")
    else:
        exported = bool(filters)
        reason = ("No android:exported; implied true by its intent-filter." if exported
                  else "No android:exported and no intent-filter, so not exported.")
        if exported and target_sdk is not None and target_sdk >= 31:
            issues.append(
                "targetSdk 31+ requires an explicit android:exported when an intent-filter is "
                "present; Android 12+ refuses to install this manifest."
            )

    own = reader.string(element, "permission")
    own_declared = element.attr("permission") is not None
    if own_declared and own is None:
        issues.append("android:permission is declared but could not be resolved.")

    def guard_for(value: Optional[str], is_declared: bool) -> Guard:
        # permission="" explicitly clears any inherited permission.
        if is_declared:
            if value is None:
                return Guard(None, "component", "unverified", "Declared permission could not be resolved.")
            return evaluate_guard(value or None, "component", declared, target_sdk)
        if kind != "activity-alias" and application_permission:
            return evaluate_guard(application_permission, "application", declared, target_sdk)
        return evaluate_guard(None, "none", declared, target_sdk)

    component = Component(
        type=kind, name=name, line=element.line, declared_exported=declared_exported,
        exported=exported, export_reason=reason,
        enabled=reader.flag(element, "enabled", True),
        guard=guard_for(own, own_declared),
        intent_filters=filters, owner=_owner(package, name), issues=issues,
    )
    for item in filters:
        categories = set(item["categories"])
        if "android.intent.action.MAIN" in item["actions"] and categories & {
            "android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER",
        }:
            component.launcher = True
        if "android.intent.category.BROWSABLE" in categories:
            component.browsable = True

    if kind == "activity-alias":
        target = reader.string(element, "targetActivity")
        component.target_activity = _class_name(package, target) if target else None

    if kind == "provider":
        for access in ("read", "write"):
            attribute = f"{access}Permission"
            if element.attr(attribute) is not None:
                guard = guard_for(reader.string(element, attribute), True)
            else:
                guard = guard_for(own, own_declared)
            setattr(component, f"{access}_guard", guard)
        component.grant_uri_permissions = bool(reader.flag(element, "grantUriPermissions", False).value)
        component.grant_uri_patterns = _patterns(reader, element, "grant-uri-permission", _PATH_KEYS)
        component.path_permissions = _patterns(
            reader, element, "path-permission",
            _PATH_KEYS + ("permission", "readPermission", "writePermission"),
        )
        authorities = reader.string(element, "authorities")
        component.authorities = [item for item in (authorities or "").split(";") if item]
    return component


def build_manifest(root: Element, resources: Optional[ResourceTable] = None) -> Manifest:
    if root.name != "manifest":
        raise ManifestError(f"Root element is <{root.name}>, expected <manifest>")
    reader = _Reader(resources)
    package = reader.string(root, "package", android=False)
    if not package:
        raise ManifestError("Manifest has no package attribute")

    min_sdk: Optional[int] = 1
    target_sdk: Optional[int] = None
    sdk_nodes = root.findall("uses-sdk")
    for node in sdk_nodes:
        if node.attr("minSdkVersion") is not None:
            min_sdk = reader.integer(node, "minSdkVersion")
        if node.attr("targetSdkVersion") is not None:
            target_sdk = reader.integer(node, "targetSdkVersion")
            if target_sdk is None:
                reader.unresolved.append(
                    f"targetSdkVersion '{reader.string(node, 'targetSdkVersion')}' is not a number")
    if not any(node.attr("targetSdkVersion") is not None for node in sdk_nodes):
        target_sdk = min_sdk  # platform default

    declared: Dict[str, str] = {}
    for node in root.findall("permission"):
        name = reader.string(node, "name")
        if not name:
            continue
        attribute = node.attr("protectionLevel")
        if attribute is None:
            declared[name] = "normal"
        elif attribute.value_type in (TYPE_INT_DEC, TYPE_INT_HEX):
            declared[name] = _PROTECTION_BASE.get(attribute.data & 0xF, "unknown")
        else:
            declared[name] = (reader.string(node, "protectionLevel") or "unknown").split("|")[0]

    requested: Dict[str, Dict[str, Any]] = {}
    for node in root.children:
        if node.name not in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            continue
        name = reader.string(node, "name")
        if not name:
            continue
        entry = {
            "name": name, "line": node.line,
            "max_sdk_version": reader.integer(node, "maxSdkVersion"),
            "sdk23_only": node.name != "uses-permission",
        }
        previous = requested.get(name)
        # A duplicate request with the wider reach is the one that matters.
        if previous is None or (previous["max_sdk_version"] is not None and (
            entry["max_sdk_version"] is None or entry["max_sdk_version"] > previous["max_sdk_version"]
        )):
            requested[name] = entry

    applications = root.findall("application")
    app = applications[0] if applications else Element(name="application", line=0)
    app_permission = reader.string(app, "permission")
    cleartext_default = target_sdk is not None and target_sdk < 28
    cleartext = reader.flag(app, "usesCleartextTraffic", cleartext_default,
                            f"platform default for targetSdk {target_sdk}")
    if target_sdk is None and cleartext.source == "default":
        cleartext = Flag(None, "unresolved", "targetSdkVersion is unknown")
    nsc = app.attr("networkSecurityConfig")
    application = {
        "line": app.line,
        "permission": app_permission or None,
        "enabled": reader.flag(app, "enabled", True),
        "debuggable": reader.flag(app, "debuggable", False, "platform default"),
        "allow_backup": reader.flag(app, "allowBackup", True, "platform default"),
        "test_only": reader.flag(app, "testOnly", False, "platform default"),
        "uses_cleartext_traffic": cleartext,
        "network_security_config_ref": nsc.raw if nsc is not None else None,
        "has_full_backup_content": app.attr("fullBackupContent") is not None,
        "has_data_extraction_rules": app.attr("dataExtractionRules") is not None,
    }

    components = []
    app_disabled = application["enabled"].value is False
    for node in app.children:
        if node.name not in COMPONENT_TAGS:
            continue
        component = _component(reader, node, package, target_sdk, min_sdk, app_permission or None, declared)
        if component:
            if app_disabled:
                component.enabled = Flag(False, "explicit", "<application android:enabled=false>")
            components.append(component)

    tree: List[Dict[str, Any]] = []

    def walk(element: Element, path: str) -> None:
        if len(tree) >= 500:
            return
        here = f"{path}/{element.name}" if path else element.name
        tree.append({"path": here, "name": element.name, "line": element.line,
                     "attributes": {(f"android:{a.name}" if a.namespace else a.name): a.raw
                                    for a in element.attributes}})
        for child in element.children:
            walk(child, here)

    walk(root, "")

    queries = [
        name for node in root.findall("queries") for item in node.findall("package")
        if (name := reader.string(item, "name"))
    ]
    return Manifest(
        package=package,
        version_name=reader.string(root, "versionName"),
        version_code=reader.integer(root, "versionCode"),
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        compile_sdk=reader.integer(root, "compileSdkVersion"),
        application=application,
        uses_permissions=list(requested.values()),
        declared_permissions=declared,
        components=components,
        uses_libraries=[v for n in app.findall("uses-library") if (v := reader.string(n, "name"))],
        queries_packages=queries,
        unresolved=list(dict.fromkeys(reader.unresolved)),
        element_tree=tree,
    )
