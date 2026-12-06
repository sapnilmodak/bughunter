"""
Mobile Rules - turns parsed APK/IPA signals (from siorf/binary_analysis's
existing APKParser and UniversalParser._enrich_ipa/_parse_macho) into
MobileFinding records.

Pure functions over already-extracted data - no re-parsing here.
"""

from typing import Any, Dict, List

from siorf.mobile.models import MobileFinding

# Android permissions considered dangerous/sensitive per the Android
# protection-level model (PROTECTION_DANGEROUS in the AOSP permission list).
_DANGEROUS_ANDROID_PERMISSIONS = {
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.BODY_SENSORS",
    "android.permission.GET_ACCOUNTS",
    # Added for API 33+ (granular media permissions replacing the old
    # storage ones) and the runtime-prompted install/alarm/overlay grants -
    # all PROTECTION_DANGEROUS or special-access on current Android.
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
}

# Special-access permissions: not PROTECTION_DANGEROUS, but each requires its
# own distinct runtime approval flow (a settings-page toggle, not the normal
# permission dialog) - worth a separate, lower-severity note rather than
# silence or being lumped into the dangerous-permission bucket.
_SPECIAL_ACCESS_ANDROID_PERMISSIONS = {
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.USE_FULL_SCREEN_INTENT",
}


def check_android(parsed: Dict[str, Any]) -> List[MobileFinding]:
    """Android findings for an already-parsed APKData-shaped dict.

    Manifest, permission, network, signing and WebView findings come from the
    shared engine's report (the same ones Binary Analysis shows). Only dicts
    without such a report use the flag-based rules below.
    """
    metadata = parsed.get("metadata", {}) or {}
    report = metadata.get("android_report")
    if report and report.get("status") != "failed":
        return [_from_report(item) for item in report["findings"]] + _content_checks(parsed)

    findings: List[MobileFinding] = []

    if metadata.get("debuggable"):
        findings.append(MobileFinding(
            rule_id="android_debuggable_enabled",
            category="binary_hardening",
            severity="high",
            description=(
                "android:debuggable is set to true in AndroidManifest.xml - a release build "
                "with this flag allows attaching a debugger, dumping memory, and bypassing "
                "many runtime protections on any device, not just development hardware."
            ),
            platform="android",
            location="application",
            evidence="android:debuggable=true",
        ))

    if metadata.get("allow_backup"):
        findings.append(MobileFinding(
            rule_id="android_allow_backup_enabled",
            category="exposure",
            severity="medium",
            description=(
                "android:allowBackup is true (or unset, which defaults to true) - app data can "
                "be extracted via 'adb backup' on non-rooted devices without user confirmation "
                "on older Android versions, potentially exposing stored credentials/tokens."
            ),
            platform="android",
            location="application",
            evidence="android:allowBackup=true",
        ))

    if metadata.get("uses_cleartext_traffic"):
        findings.append(MobileFinding(
            rule_id="android_cleartext_traffic_allowed",
            category="transport_security",
            severity="high",
            description=(
                "android:usesCleartextTraffic is true - the app permits plaintext HTTP traffic, "
                "exposing network communication to interception and tampering on untrusted networks."
            ),
            platform="android",
            location="application",
            evidence="android:usesCleartextTraffic=true",
        ))

    min_sdk = parsed.get("min_sdk")
    if isinstance(min_sdk, int) and min_sdk < 23:
        findings.append(MobileFinding(
            rule_id="android_outdated_min_sdk",
            category="binary_hardening",
            severity="low",
            description=(
                f"minSdkVersion is {min_sdk} (below API 23/Android 6.0) - the app can be "
                "installed on platform versions that predate runtime permissions, "
                "Network Security Config, and other modern platform-level mitigations."
            ),
            platform="android",
            location="uses-sdk",
            evidence=f"minSdkVersion={min_sdk}",
        ))

    exported_components = metadata.get("exported_components") or []
    component_permissions = metadata.get("component_permissions") or {}
    component_types = metadata.get("component_types") or {}
    for component in exported_components[:40]:
        guard = component_permissions.get(component)
        ctype = component_types.get(component, "component")
        if guard:
            # Exported AND permission-guarded is a normal, intentional pattern
            # (e.g. BIND_JOB_SERVICE-protected services) - not the same risk
            # as exported with no guard at all (GAP-02/GAP-03).
            findings.append(MobileFinding(
                rule_id="android_exported_component_guarded",
                category="exposure",
                severity="low",
                description=(
                    f"{ctype.capitalize()} '{component}' is exported but guarded by permission "
                    f"'{guard}' - confirm that permission's protection level (normal/dangerous/"
                    "signature/signatureOrSystem) actually restricts callers to what's intended; "
                    "a 'normal' protection level permission is still requestable by any app."
                ),
                platform="android",
                location=component,
                evidence=f"android:exported=true, permission={guard}",
            ))
        else:
            findings.append(MobileFinding(
                rule_id="android_exported_component",
                category="exposure",
                # Content providers are the highest-impact unguarded-export case
                # (direct data read/write via ContentResolver from any caller);
                # activities/services/receivers default to medium.
                severity="high" if ctype == "provider" else "medium",
                description=(
                    f"{ctype.capitalize()} '{component}' is exported (android:exported=\"true\" or "
                    "implied by an intent-filter) with no permission guard - it is reachable by any "
                    "other app on the device. Exported activities/services/receivers/providers with "
                    "no additional guard are a common privilege-escalation and data-leak vector."
                ),
                platform="android",
                location=component,
                evidence="android:exported=true, permission=none",
            ))

    if metadata.get("exported_status_undetermined"):
        findings.append(MobileFinding(
            rule_id="android_exported_status_undetermined",
            category="exposure",
            severity="info",
            description=(
                "This manifest declares activities/services/receivers/providers, but the parser "
                "could not resolve which are exported (android:exported or intent-filter "
                "resolution failed for this manifest's encoding). Do not treat this as \"nothing "
                "is exported\" - manual review of AndroidManifest.xml is needed."
            ),
            platform="android",
            location="AndroidManifest.xml",
            evidence="exported_status=undetermined",
        ))

    permissions = parsed.get("permissions") or []
    dangerous = sorted(
        {p for p in permissions if p.upper() in {d.upper() for d in _DANGEROUS_ANDROID_PERMISSIONS}}
    )
    if dangerous:
        findings.append(MobileFinding(
            rule_id="android_dangerous_permissions_requested",
            category="permissions",
            severity="info",
            description=(
                f"App requests {len(dangerous)} dangerous-protection-level permission(s): "
                f"{', '.join(dangerous[:10])}{'...' if len(dangerous) > 10 else ''}. "
                "Each should be reviewed for least-privilege justification."
            ),
            platform="android",
            location="uses-permission",
            evidence=", ".join(dangerous[:10]),
        ))

    special_access = sorted(
        {p for p in permissions if p.upper() in {d.upper() for d in _SPECIAL_ACCESS_ANDROID_PERMISSIONS}}
    )
    if special_access:
        findings.append(MobileFinding(
            rule_id="android_special_access_permissions_requested",
            category="permissions",
            severity="info",
            description=(
                f"App requests {len(special_access)} special-access permission(s), each requiring "
                f"its own settings-page approval flow rather than the normal runtime dialog: "
                f"{', '.join(special_access)}."
            ),
            platform="android",
            location="uses-permission",
            evidence=", ".join(special_access),
        ))

    nsc_probe = metadata.get("network_security_probe") or {}
    if nsc_probe.get("cleartext_permitted_domains"):
        findings.append(MobileFinding(
            rule_id="android_nsc_permits_cleartext",
            category="transport_security",
            severity="medium",
            description=(
                "The app's Network Security Config explicitly permits cleartext traffic for "
                "one or more domains (cleartextTrafficPermitted), weakening transport security "
                "for those hosts even if usesCleartextTraffic is otherwise false."
            ),
            platform="android",
            location="network_security_config",
            evidence="cleartextTrafficPermitted=true",
        ))

    webview_classes = metadata.get("webview_classes") or []
    if "webview_js_bridge" in (parsed.get("indicators") or []):
        findings.append(MobileFinding(
            rule_id="android_webview_js_bridge",
            category="exposure",
            severity="medium",
            description=(
                "A string matching addJavascriptInterface/setJavaScriptEnabled was found. No "
                "method-level evidence is available, so this is not a confirmed WebView bridge."
            ),
            platform="android",
            location=", ".join(webview_classes[:5]) or "webview",
            evidence="string match: addJavascriptInterface/setJavaScriptEnabled",
            confidence="low",
            validation_status="needs_review",
        ))

    queries_packages = metadata.get("queries_packages") or []
    if len(queries_packages) > 20:
        findings.append(MobileFinding(
            rule_id="android_broad_package_visibility",
            category="permissions",
            severity="low",
            description=(
                f"The app declares <queries> visibility for {len(queries_packages)} other "
                "packages - broad package-visibility queries can be used for device "
                "fingerprinting (installed-app enumeration) on Android 11+."
            ),
            platform="android",
            location="queries",
            evidence=f"{len(queries_packages)} package(s)",
        ))

    return findings + _content_checks(parsed)


def _from_report(item: Dict[str, Any]) -> MobileFinding:
    summary = "; ".join(
        str(e.get("detail", "")) + (f" [line {e['line']}]" if e.get("line") else "")
        for e in item["evidence"]
    )
    return MobileFinding(
        rule_id=item["rule_id"], category=item["category"], severity=item["severity"],
        description=item["description"], platform="android", location=item["location"],
        evidence=summary[:1000], title=item["title"], confidence=item["confidence"],
        validation_status=item["validation_status"], exploitability=item["exploitability"],
        component=item["component"], remediation=item["remediation"],
        evidence_items=item["evidence"], fingerprint=item["fingerprint"],
        evidence_sha256=item["evidence_sha256"], provenance=item["provenance"],
    )


def _content_checks(parsed: Dict[str, Any]) -> List[MobileFinding]:
    """String-level checks over archive contents. These are leads to review."""
    findings: List[MobileFinding] = []
    metadata = parsed.get("metadata", {}) or {}

    ssl_signals = metadata.get("ssl_signals") or []
    if ssl_signals:
        findings.append(MobileFinding(
            rule_id="android_ssl_pinning_or_tls_override_present",
            category="transport_security",
            severity="info",
            description=(
                f"{len(ssl_signals)} class file(s)/DEX region(s) reference certificate-pinning "
                "or TLS-trust-override APIs (X509TrustManager/HostnameVerifier/CertificatePinner). "
                "This can be legitimate pinning, but a permissive TrustManager/HostnameVerifier "
                "implementation that accepts all certificates would defeat TLS validation - "
                "manual review of the implementation is required."
            ),
            platform="android",
            location="dex",
            evidence=f"{len(ssl_signals)} match(es)",
            confidence="low",
            validation_status="needs_review",
        ))

    root_signals = metadata.get("root_signals") or []
    if root_signals:
        findings.append(MobileFinding(
            rule_id="android_root_detection_present",
            category="binary_hardening",
            severity="info",
            description=(
                f"{len(root_signals)} file(s) contain root-detection-style string patterns "
                "(su binary paths, Magisk, busybox). Informational: indicates the app attempts "
                "root/jailbreak detection, which is a defensive control, not a vulnerability."
            ),
            platform="android",
            location="dex",
            evidence=f"{len(root_signals)} match(es)",
            confidence="low",
            validation_status="detected",
        ))

    secrets = parsed.get("secrets") or []
    for secret in secrets[:30]:
        findings.append(MobileFinding(
            rule_id="android_hardcoded_secret",
            category="hardcoded_secret",
            severity="high",
            confidence="medium",
            validation_status="needs_review",
            description=(
                f"A hardcoded credential-shaped string was found in '{secret.get('source', 'unknown')}': "
                f"key pattern '{secret.get('name', '')}'. Hardcoded API keys/tokens/passwords in a "
                "shipped APK are trivially extractable by any user via unzip/strings."
            ),
            platform="android",
            location=str(secret.get("source", "")),
            evidence=str(secret.get("value_preview", ""))[:20],
        ))

    return findings


def check_ios(bundle_metadata: Dict[str, Any]) -> List[MobileFinding]:
    """Run all iOS/IPA static rules over the metadata dict produced by the mobile IPA analyzer."""
    findings: List[MobileFinding] = []

    ats = bundle_metadata.get("ats") or {}
    if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads"):
        findings.append(MobileFinding(
            rule_id="ios_ats_arbitrary_loads_allowed",
            category="transport_security",
            severity="high",
            description=(
                "NSAppTransportSecurity.NSAllowsArbitraryLoads is true in Info.plist - App "
                "Transport Security is globally disabled, permitting plaintext HTTP and "
                "weak/legacy TLS connections app-wide instead of per-domain exceptions."
            ),
            platform="ios",
            location="Info.plist / NSAppTransportSecurity",
            evidence="NSAllowsArbitraryLoads=true",
        ))

    exception_domains = ats.get("NSExceptionDomains") if isinstance(ats, dict) else None
    if isinstance(exception_domains, dict):
        insecure_domains = [
            domain for domain, cfg in exception_domains.items()
            if isinstance(cfg, dict) and cfg.get("NSExceptionAllowsInsecureHTTPLoads")
        ]
        if insecure_domains:
            findings.append(MobileFinding(
                rule_id="ios_ats_exception_domains_insecure",
                category="transport_security",
                severity="medium",
                description=(
                    f"{len(insecure_domains)} ATS exception domain(s) explicitly allow insecure "
                    f"HTTP loads: {', '.join(insecure_domains[:10])}. Each exception weakens "
                    "transport security for that domain and should be justified."
                ),
                platform="ios",
                location="Info.plist / NSAppTransportSecurity / NSExceptionDomains",
                evidence=", ".join(insecure_domains[:10]),
            ))

    url_schemes = bundle_metadata.get("url_schemes") or []
    if url_schemes:
        findings.append(MobileFinding(
            rule_id="ios_custom_url_scheme_registered",
            category="exposure",
            severity="info",
            description=(
                f"App registers {len(url_schemes)} custom URL scheme(s): "
                f"{', '.join(url_schemes[:10])}. Custom URL schemes are a common inter-app "
                "attack surface (URL scheme hijacking, unvalidated deep-link parameters) - "
                "verify handlers validate/sanitize all incoming URL parameters."
            ),
            platform="ios",
            location="Info.plist / CFBundleURLTypes",
            evidence=", ".join(url_schemes[:10]),
        ))

    if bundle_metadata.get("provisioning_files"):
        findings.append(MobileFinding(
            rule_id="ios_embedded_provisioning_profile",
            category="exposure",
            severity="info",
            description=(
                "An embedded.mobileprovision file is bundled in the IPA. This is normal for "
                "ad-hoc/enterprise distribution but leaks the signing team identifier and "
                "provisioned device UDIDs to anyone who extracts the archive."
            ),
            platform="ios",
            location="embedded.mobileprovision",
            evidence=str(bundle_metadata.get("team_identifier", "")),
        ))

    entitlements = bundle_metadata.get("entitlements") or []
    for entitlement_doc in entitlements:
        if not isinstance(entitlement_doc, dict):
            continue
        if entitlement_doc.get("get-task-allow"):
            findings.append(MobileFinding(
                rule_id="ios_get_task_allow_entitlement",
                category="binary_hardening",
                severity="high",
                description=(
                    "The get-task-allow entitlement is true - this permits any process to attach "
                    "as a debugger to the app. This entitlement must be false/absent in a "
                    "production App Store build; true is expected only for development builds."
                ),
                platform="ios",
                location="entitlements",
                evidence="get-task-allow=true",
            ))

    secrets = bundle_metadata.get("secrets") or []
    for secret in secrets[:30]:
        is_macho = secret.get("source") == "macho_binary"
        location = "Mach-O binary" if is_macho else "IPA archive"
        source_desc = (
            "in the main Mach-O executable, extractable via 'strings' on the binary"
            if is_macho
            else "in the IPA archive (e.g. a bundled config/plist/resource file), "
            "extractable by simply unzipping the IPA"
        )
        findings.append(MobileFinding(
            rule_id="ios_hardcoded_secret",
            category="hardcoded_secret",
            severity="high",
            description=(
                f"A hardcoded credential-shaped string was found {source_desc}: "
                f"key pattern '{secret.get('name', '')}'."
            ),
            platform="ios",
            location=location,
            evidence=str(secret.get("value_preview", ""))[:20],
        ))

    return findings
