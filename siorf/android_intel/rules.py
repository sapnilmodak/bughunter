"""
Canonical Android findings, shared by Mobile Analysis and Binary Analysis.

Severity, confidence, validation status and exploitability are separate fields.
A static finding claims only what static evidence shows: "reachable by other
apps" is a manifest fact, not a demonstrated exploit, and nothing here is ever
marked confirmed or runtime verified.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Dict, List, Optional

from siorf.android_intel.manifest import Component, Manifest

ENGINE = "siorf.android_intel"
ENGINE_VERSION = "1.0.0"
MANIFEST_FILE = "AndroidManifest.xml"
_STRENGTH_ORDER = {"none": 0, "unverified": 1, "weak": 2, "strong": 3}
_BROAD_PACKAGE_VISIBILITY = 20


class RuleRun:
    """Collects findings and the outcome of every rule, including quiet ones."""

    def __init__(self, artifact_sha256: str) -> None:
        self.artifact_sha256 = artifact_sha256
        self.findings: List[Dict[str, Any]] = []
        self.rules: List[Dict[str, Any]] = []

    def add(
        self, rule_id: str, *, title: str, category: str, severity: str, description: str,
        evidence: List[Dict[str, Any]], location: str, remediation: str,
        confidence: str = "high", validation_status: str = "static_verified",
        exploitability: str = "not_assessed", component: Optional[str] = None,
    ) -> None:
        material = json.dumps([rule_id, component, location, evidence], sort_keys=True, default=str)
        fingerprint = hashlib.sha256(material.encode()).hexdigest()[:32]
        self.findings.append({
            "rule_id": rule_id, "title": title, "category": category, "severity": severity,
            "confidence": confidence, "validation_status": validation_status,
            "exploitability": exploitability, "description": description,
            "remediation": remediation, "component": component, "location": location,
            "evidence": evidence, "platform": "android", "fingerprint": fingerprint,
            "provenance": {"engine": ENGINE, "engine_version": ENGINE_VERSION,
                           "artifact_sha256": self.artifact_sha256},
            "evidence_sha256": hashlib.sha256(
                f"{self.artifact_sha256}:{material}".encode()).hexdigest(),
        })

    def rule(self, check: str, title: str, status: str, evaluated: int = 0,
             matched: int = 0, reason: str = "") -> None:
        self.rules.append({"check": check, "title": title, "status": status,
                           "evaluated": evaluated, "matched": matched, "reason": reason})

    def run(self, check: str, title: str, body: Callable[[], "tuple[int, str, str]"]) -> None:
        """Run one check. `body` returns (evaluated count, forced status or '', reason)."""
        before = len(self.findings)
        try:
            evaluated, status, reason = body()
        except Exception as exc:  # noqa: BLE001 - one broken check must be visible, not fatal
            del self.findings[before:]
            self.rule(check, title, "error", reason=f"{type(exc).__name__}: {exc}"[:300])
            return
        matched = len(self.findings) - before
        self.rule(check, title, status or ("findings" if matched else "passed"), evaluated, matched, reason)


def _attr(line: int, detail: str) -> Dict[str, Any]:
    return {"type": "manifest", "file": MANIFEST_FILE, "line": line, "detail": detail}


def _setting_check(run: RuleRun, manifest: Manifest, key: str, rule_id: str,
                   found: Callable[[Any], None]) -> "tuple[int, str, str]":
    flag = manifest.application[key]
    if flag.value is None:
        return 1, "inconclusive", flag.detail
    if flag.value:
        found(flag)
    return 1, "", flag.detail


def _application_checks(run: RuleRun, manifest: Manifest, network: Dict[str, Any]) -> None:
    app = manifest.application
    line = app["line"]
    target = manifest.target_sdk

    def debuggable() -> "tuple[int, str, str]":
        return _setting_check(run, manifest, "debuggable", "android_debuggable_enabled", lambda flag: run.add(
            "android_debuggable_enabled", title="Application is debuggable", category="binary_hardening",
            severity="high", location="application", evidence=[_attr(line, flag.detail)],
            description="android:debuggable is true: anyone with device or ADB access can attach a debugger "
                        "and read the app's memory and private data.",
            remediation="Remove android:debuggable from release builds.",
            exploitability="requires_device_access",
        ))

    def backup() -> "tuple[int, str, str]":
        def found(flag: Any) -> None:
            ruled = app["has_data_extraction_rules"] or app["has_full_backup_content"]
            restricted = (target or 0) >= 31
            severity = "info" if ruled else ("low" if restricted else "medium")
            note = []
            if ruled:
                note.append("Backup rules are declared; review what they include.")
            if restricted:
                note.append("With targetSdk 31+, `adb backup` no longer includes app data for non-debuggable apps; "
                            "cloud and device-to-device backup still apply.")
            run.add(
                "android_allow_backup_enabled", title="Application data backup is allowed", category="exposure",
                severity=severity, location="application",
                evidence=[_attr(line, flag.detail if flag.source == "explicit"
                                else "android:allowBackup is absent; the platform default is true")],
                description="android:allowBackup is effectively true, so app data can leave the device through "
                            "backup. " + " ".join(note),
                remediation="Set android:allowBackup=\"false\", or exclude sensitive files with "
                            "android:dataExtractionRules / android:fullBackupContent.",
                validation_status="needs_review" if ruled else "static_verified",
            )
        return _setting_check(run, manifest, "allow_backup", "android_allow_backup_enabled", found)

    def cleartext() -> "tuple[int, str, str]":
        flag = app["uses_cleartext_traffic"]
        overridden = bool(app["network_security_config_ref"])
        if overridden:
            base = network.get("base_cleartext_permitted")
            if network.get("status") != "analyzed":
                return 1, "inconclusive", ("A networkSecurityConfig overrides this setting on Android 7+, and it "
                                           "could not be analyzed: " + network.get("detail", ""))
            if base is False and (manifest.min_sdk or 1) >= 24:
                return 1, "", "Network Security Config forbids cleartext by default."
        if flag.value is None:
            return 1, "inconclusive", flag.detail
        effective = flag.value
        evidence = [_attr(line, flag.detail if flag.source == "explicit"
                          else f"android:usesCleartextTraffic is absent; default true for targetSdk {target}")]
        if overridden and network.get("base_cleartext_permitted") is not None:
            effective = network["base_cleartext_permitted"] or ((manifest.min_sdk or 1) < 24 and flag.value)
            evidence.append({"type": "network_security_config", "file": network.get("file"),
                             "detail": f"base-config cleartextTrafficPermitted="
                                       f"{str(network['base_cleartext_permitted']).lower()}"})
        if effective:
            run.add(
                "android_cleartext_traffic_allowed", title="Cleartext HTTP traffic is permitted",
                category="transport_security",
                severity="high" if flag.source == "explicit" else "medium",
                location="application", evidence=evidence,
                description="The app permits unencrypted network traffic. Whether any request actually uses "
                            "HTTP is not established by the manifest.",
                remediation="Set android:usesCleartextTraffic=\"false\" and use HTTPS.",
            )
        return 1, "", ""

    def nsc() -> "tuple[int, str, str]":
        if network.get("status") == "not_configured":
            return 0, "skipped", "No networkSecurityConfig is declared."
        if network.get("status") != "analyzed":
            return 0, "inconclusive", network.get("detail", "")
        for entry in network["cleartext_domains"]:
            run.add(
                "android_nsc_permits_cleartext", title="Cleartext permitted for specific domains",
                category="transport_security", severity="medium",
                location=f"{network['file']}:{entry['line']}",
                evidence=[{"type": "network_security_config", "file": network["file"], "line": entry["line"],
                           "detail": "cleartextTrafficPermitted=true for " + (", ".join(entry["domains"]) or "?")}],
                description="The Network Security Config explicitly allows unencrypted traffic to these domains.",
                remediation="Remove the cleartext exception or limit it to debug builds.",
            )
        for entry in network["user_certificates_trusted"]:
            run.add(
                "android_nsc_trusts_user_certificates", title="User-installed certificate authorities are trusted",
                category="transport_security", severity="medium",
                location=f"{network['file']}:{entry['line']}",
                evidence=[{"type": "network_security_config", "file": network["file"], "line": entry["line"],
                           "detail": f"<certificates src=\"user\"> in <{entry['scope']}>"}],
                description="Trusting user-added CAs lets anyone who can install a certificate on the device "
                            "intercept TLS traffic.",
                remediation="Trust user certificates only inside <debug-overrides>.",
            )
        return 1, "", ""

    def min_sdk() -> "tuple[int, str, str]":
        if manifest.min_sdk is None:
            return 0, "inconclusive", "minSdkVersion is unknown."
        if manifest.min_sdk < 23:
            run.add(
                "android_outdated_min_sdk", title="Supports outdated Android versions",
                category="binary_hardening", severity="low", location="uses-sdk",
                evidence=[_attr(0, f"minSdkVersion={manifest.min_sdk}")],
                description=f"minSdkVersion {manifest.min_sdk} allows installation on versions that predate "
                            "runtime permissions and later platform mitigations.",
                remediation="Raise minSdkVersion to at least 23.",
            )
        return 1, "", ""

    def test_only() -> "tuple[int, str, str]":
        return _setting_check(run, manifest, "test_only", "android_test_only", lambda flag: run.add(
            "android_test_only", title="Application is marked testOnly", category="binary_hardening",
            severity="medium", location="application", evidence=[_attr(line, flag.detail)],
            description="android:testOnly marks a development build.",
            remediation="Ship a release build without android:testOnly.",
        ))

    run.run("manifest.debuggable", "Debuggable build", debuggable)
    run.run("manifest.allow_backup", "Data backup", backup)
    run.run("manifest.cleartext", "Cleartext traffic", cleartext)
    run.run("network.security_config", "Network Security Config", nsc)
    run.run("manifest.min_sdk", "Minimum SDK", min_sdk)
    run.run("manifest.test_only", "Test-only build", test_only)

    def visibility() -> "tuple[int, str, str]":
        count = len(manifest.queries_packages)
        if count > _BROAD_PACKAGE_VISIBILITY:
            run.add(
                "android_broad_package_visibility", title="Broad package visibility", category="permissions",
                severity="low", location="queries", evidence=[_attr(0, f"{count} <queries><package> entries")],
                description=f"The app can see {count} other named packages, usable for device fingerprinting.",
                remediation="Query only the packages the app needs.",
            )
        return count, "", ""

    run.run("manifest.package_visibility", "Package visibility", visibility)


def protection_of(component: Component) -> Dict[str, str]:
    """The weakest permission check in front of a component."""
    if component.type == "provider":
        guards = [("read", component.read_guard), ("write", component.write_guard)]
    else:
        guards = [("access", component.guard)]
    access, weakest = min(guards, key=lambda item: _STRENGTH_ORDER[item[1].strength])
    detail = " ".join(f"{name.capitalize()}: {guard.detail}" for name, guard in guards) \
        if len(guards) > 1 else weakest.detail
    return {"strength": weakest.strength, "weakest_access": access, "detail": detail}


def exposure_status(component: Component) -> str:
    if component.enabled.value is False:
        return "disabled"
    if component.exported is None:
        return "undetermined"
    if not component.exported:
        return "not_exported"
    return "protected" if protection_of(component)["strength"] == "strong" else "exposed"


_KIND = {"activity": "Activity", "activity-alias": "Activity alias", "service": "Service",
         "receiver": "Broadcast receiver", "provider": "Content provider"}


def _component_evidence(component: Component) -> List[Dict[str, Any]]:
    evidence = [_attr(component.line, component.export_reason)]
    if component.type == "provider":
        for access, guard in (("read", component.read_guard), ("write", component.write_guard)):
            evidence.append(_attr(component.line, f"{access} permission: {guard.permission or 'none'} "
                                                  f"(source: {guard.source}, {guard.strength})"))
    else:
        guard = component.guard
        evidence.append(_attr(component.line, f"permission: {guard.permission or 'none'} "
                                              f"(source: {guard.source}, {guard.strength})"))
    for item in component.intent_filters[:5]:
        evidence.append(_attr(item["line"], "intent-filter actions=" + ",".join(item["actions"])
                              + " categories=" + ",".join(item["categories"])))
    return evidence


def _component_finding(run: RuleRun, component: Component, bypassed: str = "") -> None:
    """`bypassed` names the permission of an alias target that the alias does not require."""
    status = exposure_status(component)
    if status == "not_exported":
        return
    kind = _KIND[component.type]
    common = dict(category="exposure", component=component.name, location=component.name,
                  evidence=_component_evidence(component))
    extra = " ".join(component.issues)
    if status == "disabled":
        if component.exported:
            run.add("android_exported_component_disabled", title=f"Disabled {kind.lower()} is declared exported",
                    severity="info", validation_status="protected", exploitability="not_reachable",
                    description=f"{kind} '{component.name}' is exported but disabled; it is unreachable unless the "
                                "app enables it at runtime.",
                    remediation="Remove the component or set android:exported=\"false\".", **common)
        return
    if status == "undetermined":
        run.add("android_exported_status_undetermined", title=f"{kind} export state is undetermined",
                severity="info", validation_status="inconclusive", exploitability="unknown",
                confidence="low",
                description=f"Whether '{component.name}' is exported could not be determined: "
                            f"{component.export_reason} Do not treat this as not exported.",
                remediation="Review the manifest manually.", **common)
        return

    protection = protection_of(component)
    strength = protection["strength"]
    if status == "protected":
        run.add("android_exported_component_protected", title=f"Exported {kind.lower()} is permission protected",
                severity="info", validation_status="protected",
                exploitability="requires_privileged_permission",
                description=f"{kind} '{component.name}' is exported and only callers holding a privileged "
                            f"permission can reach it. {protection['detail']} {extra}".strip(),
                remediation="No change needed if the exposure is intentional.", **common)
        return

    if component.type == "provider":
        severity = "high" if strength == "none" else "medium"
    elif strength == "none":
        if component.launcher:
            severity = "info"
        elif component.type in ("service", "receiver") or component.browsable:
            severity = "medium"
        else:
            severity = "low"
    else:
        severity = "low"

    if strength == "none":
        rule_id, exploitability, validation = "android_exported_component", "reachable_by_any_app", "static_verified"
        guard_text = (f"No permission protects {protection['weakest_access']} access."
                      if component.type == "provider" else "No permission protects it.")
    else:
        rule_id = "android_exported_component_guarded"
        validation = "needs_review"
        exploitability = ("requires_obtainable_permission" if strength == "weak" else "unknown")
        guard_text = protection["detail"]

    context = []
    if bypassed:
        severity = "medium" if severity in ("info", "low") else severity
        context.append(f"Its target activity requires '{bypassed}', which this alias does not: "
                       "callers reach the target through the alias without that permission.")
    if component.launcher:
        context.append("It is a launcher entry point, so being exported is expected.")
    if component.browsable:
        context.append("It is BROWSABLE: web links can launch it with attacker-chosen data.")
    if component.owner == "library":
        context.append("It comes from a third-party library.")
    run.add(rule_id, title=f"{kind} is reachable by other apps", severity=severity,
            exploitability=exploitability, validation_status=validation,
            description=" ".join(filter(None, [
                f"{kind} '{component.name}' is exported. {component.export_reason}", guard_text,
                *context, extra,
                "What a caller can achieve depends on the component's code, which this check does not assess.",
            ])),
            remediation="Set android:exported=\"false\" if other apps do not need it; otherwise require a "
                        "signature-level permission and validate all incoming data.", **common)


def _component_checks(run: RuleRun, manifest: Manifest) -> None:
    for tags, check, title in (
        (("activity", "activity-alias"), "component.activities", "Exported activities"),
        (("service",), "component.services", "Exported services"),
        (("receiver",), "component.receivers", "Exported broadcast receivers"),
        (("provider",), "component.providers", "Exported content providers"),
    ):
        members = [item for item in manifest.components if item.type in tags]

        def body(members: List[Component] = members) -> "tuple[int, str, str]":
            guarded = {c.name: c.guard.permission for c in manifest.components
                       if c.type == "activity" and c.guard.strength == "strong"}
            for component in members:
                bypassed = ""
                if component.type == "activity-alias" and component.guard.strength != "strong":
                    bypassed = guarded.get(component.target_activity or "", "")
                _component_finding(run, component, bypassed)
            unknown = sum(1 for c in members if exposure_status(c) == "undetermined")
            if not members:
                return 0, "skipped", "None declared."
            if unknown:
                return len(members), "inconclusive", f"{unknown} component(s) undetermined."
            return len(members), "", ""

        run.run(check, title, body)

    def explicit_exported() -> "tuple[int, str, str]":
        if manifest.target_sdk is None:
            return 0, "inconclusive", "targetSdkVersion is unknown."
        if manifest.target_sdk < 31:
            return 0, "skipped", "Applies to targetSdk 31 and higher."
        for component in manifest.components:
            if component.type != "provider" and component.intent_filters and component.declared_exported is None \
                    and "No android:exported" in component.export_reason:
                run.add("android_missing_explicit_exported", title="Missing explicit android:exported",
                        category="binary_hardening", severity="low", component=component.name,
                        location=component.name, evidence=_component_evidence(component),
                        description=f"'{component.name}' has an intent-filter but no android:exported; Android 12+ "
                                    "rejects installation.",
                        remediation="Declare android:exported explicitly.")
        return len(manifest.components), "", ""

    run.run("component.explicit_exported", "Explicit exported attribute (Android 12+)", explicit_exported)


def _permission_checks(run: RuleRun, permissions: List[Dict[str, Any]]) -> None:
    def group(check: str, title: str, rule_id: str, label: str, selected: List[Dict[str, Any]]):
        def body() -> "tuple[int, str, str]":
            if selected:
                names = [item["name"] for item in selected]
                run.add(
                    rule_id, title=title, category="permissions", severity="info", location="uses-permission",
                    evidence=[_attr(0, " ".join(["uses-permission", item["name"], *item["notes"]]))
                              for item in selected],
                    description=f"The app requests {len(names)} {label} permission(s): {', '.join(names)}. "
                                "Requesting is not the same as being granted; review each for necessity.",
                    remediation="Remove permissions the app does not need.",
                    exploitability="not_applicable",
                )
            return len(permissions), "", ""

        run.run(check, title, body)

    group("permissions.dangerous", "Dangerous permissions requested",
          "android_dangerous_permissions_requested", "dangerous-level",
          [item for item in permissions if item["protection_level"] == "dangerous"])
    group("permissions.special_access", "Special-access permissions requested",
          "android_special_access_permissions_requested", "special-access",
          [item for item in permissions if item["special_access"]])


def _webview_checks(run: RuleRun, manifest: Manifest, dex: Optional[Dict[str, Any]]) -> None:
    checks = (("webview.javascript_enabled", "WebView JavaScript enabled"),
              ("webview.javascript_bridge", "WebView native JavaScript bridge"))
    unavailable = ""
    if dex is None:
        unavailable = "DEX analysis did not run."
    elif not dex["dex_files"]:
        unavailable = "The package contains no classes.dex."
    elif not dex["parsed_dex_files"]:
        unavailable = "No DEX file could be parsed."
    if unavailable:
        for check, title in checks:
            run.rule(check, title, "skipped", reason=unavailable)
        return

    gaps = []
    if dex["parsed_dex_files"] < len(dex["dex_files"]):
        gaps.append("some DEX files could not be parsed")
    if dex["methods_partially_decoded"]:
        gaps.append(f"{dex['methods_partially_decoded']} method(s) only partly decoded")
    if dex["timed_out"]:
        gaps.append("DEX walk timed out")
    gap_text = "; ".join(gaps)

    def evidence(call: Dict[str, Any], detail: str) -> List[Dict[str, Any]]:
        return [{"type": "dex_instruction", "file": call["dex_file"], "class": call["class_name"],
                 "method": call["method"], "offset_units": call["offset_units"],
                 "detail": f"invoke {call['target']} {detail}".strip()}]

    def finish(name: str, matched: int) -> "tuple[int, str, str]":
        if matched:
            return dex["methods_walked"], "", gap_text
        reason = gap_text
        if dex["string_references"][name]:
            reason = "; ".join(filter(None, [
                reason, f"'{name}' appears as a method reference, but no WebView invocation was found"]))
        return dex["methods_walked"], "inconclusive" if gaps else "", reason

    def javascript() -> "tuple[int, str, str]":
        matched = 0
        for call in dex["calls"]["setJavaScriptEnabled"]:
            argument = call.get("argument")
            if argument is False:
                continue
            matched += 1
            known = argument is True
            run.add(
                "android_webview_javascript_enabled",
                title="WebView enables JavaScript" if known else "WebView JavaScript setting is not constant",
                category="exposure", severity="low" if known else "info",
                confidence="high" if known else "low",
                validation_status="static_verified" if known else "needs_review",
                location=f"{call['class_name']}->{call['method']}", component=call["class_name"],
                evidence=evidence(call, "argument=true" if known else "argument not statically resolved"),
                description="setJavaScriptEnabled is called " + (
                    "with true." if known else "with a value static analysis could not determine.")
                + " This matters when the WebView loads content an attacker can influence, which is not assessed here.",
                remediation="Disable JavaScript unless required, and load only trusted content.",
            )
        return finish("setJavaScriptEnabled", matched)

    def bridge() -> "tuple[int, str, str]":
        legacy = manifest.min_sdk is not None and manifest.min_sdk < 17
        for call in dex["calls"]["addJavascriptInterface"]:
            name = call.get("interface_name")
            run.add(
                "android_webview_js_bridge", title="WebView exposes a native JavaScript bridge",
                category="exposure", severity="high" if legacy else "medium",
                validation_status="needs_review",
                location=f"{call['class_name']}->{call['method']}", component=call["class_name"],
                evidence=evidence(call, f"interface name={name!r}" if name else "interface name not resolved"),
                description="addJavascriptInterface is invoked, exposing a native object to page script. "
                            "Whether untrusted content can reach this WebView is not established."
                + (f" minSdkVersion {manifest.min_sdk} includes versions where script can reach arbitrary "
                   "methods through reflection (CVE-2012-6636)." if legacy else ""),
                remediation="Expose only @JavascriptInterface methods that are safe for hostile input, and load "
                            "only trusted content in this WebView.",
            )
        return finish("addJavascriptInterface", len(dex["calls"]["addJavascriptInterface"]))

    run.run(*checks[0], javascript)
    run.run(*checks[1], bridge)


def _code_checks(run: RuleRun, dex: Optional[Dict[str, Any]]) -> None:
    checks = (("tls.trust_validation", "TLS certificate and hostname validation"),
              ("dataflow.external_input", "External input reaching sensitive calls"),
              ("control.root_detection", "Root detection logic"))
    if dex is None or not dex["parsed_dex_files"]:
        for check, title in checks:
            run.rule(check, title, "skipped", reason="No DEX code was analyzed.")
        return
    gaps = "; ".join(filter(None, [
        "some DEX files could not be parsed" if dex["parsed_dex_files"] < len(dex["dex_files"]) else "",
        f"{dex['methods_partially_decoded']} method(s) only partly decoded"
        if dex["methods_partially_decoded"] else "",
        "DEX walk timed out" if dex["timed_out"] else "",
    ]))

    def done(matched: int, note: str) -> "tuple[int, str, str]":
        status = "" if matched else ("inconclusive" if gaps else "")
        return dex["methods_walked"], status, "; ".join(filter(None, [gaps, note]))

    def where(item: Dict[str, Any], detail: str) -> Dict[str, Any]:
        return dict(
            location=f"{item['class_name']}->{item['method']}", component=item["class_name"],
            evidence=[{"type": "dex_instruction", "file": item["dex_file"], "class": item["class_name"],
                       "method": item["method"], "offset_units": item["offset_units"], "detail": detail}],
        )

    def tls() -> "tuple[int, str, str]":
        for item in dex["trust_validators"]:
            server = item["method"] == "checkServerTrusted"
            run.add(
                "android_trust_validator_bypass",
                title="TLS validator accepts everything", category="transport_security",
                severity="high", validation_status="needs_review",
                description=(
                    f"{item['class_name']} implements {item['interface']} and "
                    + ("checkServerTrusted returns without checking the certificate chain."
                       if server else "verify returns true for every hostname.")
                    + " Whether a network client actually installs this class is not established."
                ),
                remediation="Remove the custom validator and use the platform's certificate and hostname checks.",
                **where(item, "returns without validation" if server else "returns constant true"),
            )
        return done(len(dex["trust_validators"]), "Only bodies that cannot be checking anything are reported.")

    def dataflow() -> "tuple[int, str, str]":
        for item in dex["data_flows"]:
            run.add(
                "android_source_to_sink_flow",
                title="External input reaches a sensitive call", category="exposure",
                severity="medium", validation_status="needs_review", confidence="medium",
                description=f"A value from {item['source']} is passed to {item['sink']} in the same method. "
                            "Validation elsewhere and reachability from another app are not assessed.",
                remediation="Validate the value against an allowlist before using it.",
                **where(item, f"{item['source']} at {item['source_offset_units']} -> {item['sink']}"),
            )
        return done(len(dex["data_flows"]),
                    "Straight-line code within one method only; flows through fields, calls or branches are not seen.")

    def root() -> "tuple[int, str, str]":
        for item in dex["root_checks"]:
            run.add(
                "android_root_detection_logic",
                title="Root detection logic present", category="binary_hardening",
                severity="info", validation_status="detected", confidence="low",
                description="A root-related path or name is passed to a call and a branch follows. This is a "
                            "defensive control; its effectiveness is not established.",
                remediation="No change required.",
                **where(item, f"string {item['marker']!r}"),
            )
        return done(len(dex["root_checks"]), "")

    for (check, title), body in zip(checks, (tls, dataflow, root)):
        run.run(check, title, body)


def _artifact_checks(run: RuleRun, signing: Optional[Dict[str, Any]], anomalies: List[Dict[str, str]]) -> None:
    def certificates() -> "tuple[int, str, str]":
        if signing is None:
            return 0, "skipped", "Signing analysis did not run."
        if not signing["signed"]:
            return 0, "inconclusive", "No signing data found; the package may be unsigned."
        debug = [c for c in signing["certificates"] if c.get("debug_certificate")]
        if debug:
            run.add(
                "android_debug_signing_certificate", title="Signed with the Android debug certificate",
                category="binary_hardening", severity="high", location="signing",
                evidence=[{"type": "certificate", "detail": f"{c['scheme']} {c['subject']} sha256={c['sha256']}"}
                          for c in debug[:3]],
                description="The package is signed with a debug certificate and is not a trustworthy release build.",
                remediation="Sign releases with a private release key.",
            )
        reason = "; ".join(signing["errors"]) or "Signature validity was not verified."
        return len(signing["certificates"]), "inconclusive" if signing["errors"] else "", reason

    def archive() -> "tuple[int, str, str]":
        for item in anomalies[:20]:
            run.add(
                "android_archive_anomaly", title="Anomalous archive entry", category="binary_hardening",
                severity="medium" if item["kind"] != "extreme_compression_ratio" else "low",
                location=item["entry"], validation_status="needs_review",
                evidence=[{"type": "archive_entry", "file": item["entry"],
                           "detail": f"{item['kind']}: {item['detail']}"}],
                description="The ZIP structure is unusual and may be used to confuse analysis tools.",
                remediation="Rebuild the package with standard tooling.",
            )
        return len(anomalies), "", ""

    run.run("signing.certificate", "Signing certificate", certificates)
    run.run("archive.structure", "Archive structure", archive)


def evaluate(
    artifact_sha256: str, manifest: Manifest, permissions: List[Dict[str, Any]],
    network: Dict[str, Any], signing: Optional[Dict[str, Any]], dex: Optional[Dict[str, Any]],
    anomalies: List[Dict[str, str]],
) -> RuleRun:
    run = RuleRun(artifact_sha256)
    _application_checks(run, manifest, network)
    _component_checks(run, manifest)
    _permission_checks(run, permissions)
    _webview_checks(run, manifest, dex)
    _code_checks(run, dex)
    _artifact_checks(run, signing, anomalies)
    return run
