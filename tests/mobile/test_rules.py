"""
Deep tests for siorf.mobile.rules: for each real check_android/check_ios
rule, one fixture that triggers it and one compliant/absent variant,
asserting on the specific rule_id/severity/category produced.
"""

from siorf.mobile.rules import check_android, check_ios


def _find(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


# --------------------------------------------------------------------------
# check_android
# --------------------------------------------------------------------------

def _base_android_parsed(**metadata_overrides):
    metadata = {
        "debuggable": False,
        "allow_backup": False,
        "uses_cleartext_traffic": False,
    }
    metadata.update(metadata_overrides)
    return {
        "package_name": "com.example.app",
        "min_sdk": 26,
        "target_sdk": 33,
        "permissions": [],
        "secrets": [],
        "indicators": [],
        "metadata": metadata,
    }


def test_android_debuggable_enabled_triggers_and_absent_when_false():
    triggered = check_android(_base_android_parsed(debuggable=True))
    hits = _find(triggered, "android_debuggable_enabled")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].category == "binary_hardening"
    assert hits[0].platform == "android"

    clean = check_android(_base_android_parsed(debuggable=False))
    assert not _find(clean, "android_debuggable_enabled")


def test_android_allow_backup_enabled_triggers_and_absent_when_false():
    triggered = check_android(_base_android_parsed(allow_backup=True))
    hits = _find(triggered, "android_allow_backup_enabled")
    assert len(hits) == 1
    assert hits[0].severity == "medium"
    assert hits[0].category == "exposure"

    clean = check_android(_base_android_parsed(allow_backup=False))
    assert not _find(clean, "android_allow_backup_enabled")


def test_android_cleartext_traffic_allowed_triggers_and_absent_when_false():
    triggered = check_android(_base_android_parsed(uses_cleartext_traffic=True))
    hits = _find(triggered, "android_cleartext_traffic_allowed")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].category == "transport_security"

    clean = check_android(_base_android_parsed(uses_cleartext_traffic=False))
    assert not _find(clean, "android_cleartext_traffic_allowed")


def test_android_outdated_min_sdk_triggers_below_23_and_not_at_or_above():
    parsed = _base_android_parsed()
    parsed["min_sdk"] = 19
    hits = _find(check_android(parsed), "android_outdated_min_sdk")
    assert len(hits) == 1
    assert hits[0].severity == "low"
    assert "19" in hits[0].evidence

    parsed_ok = _base_android_parsed()
    parsed_ok["min_sdk"] = 23
    assert not _find(check_android(parsed_ok), "android_outdated_min_sdk")

    # Non-int min_sdk (e.g. None/parsed failure) must not crash or trigger.
    parsed_none = _base_android_parsed()
    parsed_none["min_sdk"] = None
    assert not _find(check_android(parsed_none), "android_outdated_min_sdk")


def test_android_exported_component_one_finding_per_component_capped_at_40():
    parsed = _base_android_parsed(exported_components=["com.example.app.MainActivity"])
    hits = _find(check_android(parsed), "android_exported_component")
    assert len(hits) == 1
    assert hits[0].location == "com.example.app.MainActivity"
    assert hits[0].severity == "medium"
    assert hits[0].category == "exposure"

    many = [f"com.example.app.Comp{i}" for i in range(50)]
    parsed_many = _base_android_parsed(exported_components=many)
    hits_many = _find(check_android(parsed_many), "android_exported_component")
    assert len(hits_many) == 40  # findings list is sliced to [:40]

    clean = _base_android_parsed(exported_components=[])
    assert not _find(check_android(clean), "android_exported_component")


def test_android_dangerous_permissions_requested_aggregates_into_single_finding():
    parsed = _base_android_parsed()
    parsed["permissions"] = [
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
        "android.permission.INTERNET",  # not dangerous, must be excluded
    ]
    hits = _find(check_android(parsed), "android_dangerous_permissions_requested")
    assert len(hits) == 1
    assert hits[0].severity == "info"
    assert hits[0].category == "permissions"
    assert "CAMERA" in hits[0].evidence
    assert "READ_CONTACTS" in hits[0].evidence
    assert "INTERNET" not in hits[0].evidence

    clean = _base_android_parsed()
    clean["permissions"] = ["android.permission.INTERNET"]
    assert not _find(check_android(clean), "android_dangerous_permissions_requested")


def test_android_dangerous_permissions_case_insensitive_match():
    parsed = _base_android_parsed()
    parsed["permissions"] = ["android.permission.camera"]  # lowercase variant
    hits = _find(check_android(parsed), "android_dangerous_permissions_requested")
    assert len(hits) == 1


def test_android_nsc_permits_cleartext_triggers_and_absent():
    parsed = _base_android_parsed(network_security_probe={"cleartext_permitted_domains": ["evil.example.com"]})
    hits = _find(check_android(parsed), "android_nsc_permits_cleartext")
    assert len(hits) == 1
    assert hits[0].severity == "medium"
    assert hits[0].category == "transport_security"

    clean = _base_android_parsed(network_security_probe={"cleartext_permitted_domains": []})
    assert not _find(check_android(clean), "android_nsc_permits_cleartext")

    clean_missing = _base_android_parsed()
    assert not _find(check_android(clean_missing), "android_nsc_permits_cleartext")


def test_android_ssl_pinning_or_tls_override_present_triggers_and_absent():
    parsed = _base_android_parsed(ssl_signals=["com/example/TrustAllManager.class"])
    hits = _find(check_android(parsed), "android_ssl_pinning_or_tls_override_present")
    assert len(hits) == 1
    assert hits[0].severity == "info"
    assert "1 match" in hits[0].evidence

    clean = _base_android_parsed(ssl_signals=[])
    assert not _find(check_android(clean), "android_ssl_pinning_or_tls_override_present")


def test_android_root_detection_present_triggers_and_absent():
    parsed = _base_android_parsed(root_signals=["/system/bin/su"])
    hits = _find(check_android(parsed), "android_root_detection_present")
    assert len(hits) == 1
    assert hits[0].severity == "info"
    assert hits[0].category == "binary_hardening"

    clean = _base_android_parsed(root_signals=[])
    assert not _find(check_android(clean), "android_root_detection_present")


def test_android_webview_js_bridge_triggers_only_via_indicator():
    parsed = _base_android_parsed(webview_classes=["com/example/BridgeWebView.class"])
    parsed["indicators"] = ["webview_js_bridge"]
    hits = _find(check_android(parsed), "android_webview_js_bridge")
    assert len(hits) == 1
    assert hits[0].severity == "medium"
    assert hits[0].category == "exposure"
    assert "BridgeWebView" in hits[0].location

    # webview_classes present but indicator absent -> no finding (rule keys
    # off the indicator, not the webview_classes metadata).
    no_indicator = _base_android_parsed(webview_classes=["com/example/BridgeWebView.class"])
    no_indicator["indicators"] = []
    assert not _find(check_android(no_indicator), "android_webview_js_bridge")


def test_android_broad_package_visibility_threshold_is_strictly_greater_than_20():
    at_threshold = _base_android_parsed(queries_packages=[f"pkg{i}" for i in range(20)])
    assert not _find(check_android(at_threshold), "android_broad_package_visibility")

    over_threshold = _base_android_parsed(queries_packages=[f"pkg{i}" for i in range(21)])
    hits = _find(check_android(over_threshold), "android_broad_package_visibility")
    assert len(hits) == 1
    assert hits[0].severity == "low"
    assert hits[0].category == "permissions"


def test_android_hardcoded_secret_one_finding_per_secret_capped_at_30():
    parsed = _base_android_parsed()
    parsed["secrets"] = [
        {"source": "res/values/strings.xml", "name": "api_key", "value_preview": "AIzaSyABCDEF12"},
    ]
    hits = _find(check_android(parsed), "android_hardcoded_secret")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].category == "hardcoded_secret"
    assert hits[0].location == "res/values/strings.xml"
    assert "api_key" in hits[0].description

    many_secrets = [{"source": f"file{i}.xml", "name": "token", "value_preview": "x" * 20} for i in range(40)]
    parsed_many = _base_android_parsed()
    parsed_many["secrets"] = many_secrets
    hits_many = _find(check_android(parsed_many), "android_hardcoded_secret")
    assert len(hits_many) == 30

    clean = _base_android_parsed()
    clean["secrets"] = []
    assert not _find(check_android(clean), "android_hardcoded_secret")


def test_check_android_clean_manifest_produces_zero_findings():
    findings = check_android(_base_android_parsed())
    assert findings == []


# --------------------------------------------------------------------------
# check_ios
# --------------------------------------------------------------------------

def test_ios_ats_arbitrary_loads_allowed_triggers_and_absent():
    triggered = check_ios({"ats": {"NSAllowsArbitraryLoads": True}})
    hits = _find(triggered, "ios_ats_arbitrary_loads_allowed")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].category == "transport_security"

    compliant = check_ios({"ats": {"NSAllowsArbitraryLoads": False}})
    assert not _find(compliant, "ios_ats_arbitrary_loads_allowed")

    missing_ats = check_ios({})
    assert not _find(missing_ats, "ios_ats_arbitrary_loads_allowed")


def test_ios_ats_exception_domains_insecure_triggers_only_for_insecure_domains():
    metadata = {
        "ats": {
            "NSExceptionDomains": {
                "insecure.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True},
                "safehost.example.org": {"NSExceptionAllowsInsecureHTTPLoads": False},
            }
        }
    }
    hits = _find(check_ios(metadata), "ios_ats_exception_domains_insecure")
    assert len(hits) == 1
    assert hits[0].severity == "medium"
    assert "insecure.example.com" in hits[0].evidence
    assert "safehost.example.org" not in hits[0].evidence

    all_secure = {
        "ats": {
            "NSExceptionDomains": {
                "safehost.example.org": {"NSExceptionAllowsInsecureHTTPLoads": False},
            }
        }
    }
    assert not _find(check_ios(all_secure), "ios_ats_exception_domains_insecure")


def test_ios_custom_url_scheme_registered_triggers_and_absent():
    hits = _find(check_ios({"url_schemes": ["myapp", "myapp-auth"]}), "ios_custom_url_scheme_registered")
    assert len(hits) == 1
    assert hits[0].severity == "info"
    assert hits[0].category == "exposure"
    assert "myapp" in hits[0].evidence

    assert not _find(check_ios({"url_schemes": []}), "ios_custom_url_scheme_registered")
    assert not _find(check_ios({}), "ios_custom_url_scheme_registered")


def test_ios_embedded_provisioning_profile_triggers_and_absent():
    hits = _find(
        check_ios({"provisioning_files": ["Payload/App.app/embedded.mobileprovision"], "team_identifier": "TEAM123"}),
        "ios_embedded_provisioning_profile",
    )
    assert len(hits) == 1
    assert hits[0].severity == "info"
    assert hits[0].evidence == "TEAM123"

    assert not _find(check_ios({"provisioning_files": []}), "ios_embedded_provisioning_profile")


def test_ios_get_task_allow_entitlement_triggers_and_absent():
    hits = _find(check_ios({"entitlements": [{"get-task-allow": True}]}), "ios_get_task_allow_entitlement")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].category == "binary_hardening"

    compliant = check_ios({"entitlements": [{"get-task-allow": False}]})
    assert not _find(compliant, "ios_get_task_allow_entitlement")

    # Non-dict entries in the entitlements list must be skipped, not crash.
    tolerant = check_ios({"entitlements": [None, "not-a-dict", {"get-task-allow": True}]})
    hits_tolerant = _find(tolerant, "ios_get_task_allow_entitlement")
    assert len(hits_tolerant) == 1


def test_ios_hardcoded_secret_labels_source_correctly_and_caps_at_30():
    metadata = {
        "secrets": [
            {"source": "archive", "name": "password", "value_preview": "hunter2xxxx"},
            {"source": "macho_binary", "name": "api_key", "value_preview": "sk_live_123"},
        ]
    }
    findings = check_ios(metadata)
    hits = _find(findings, "ios_hardcoded_secret")
    assert len(hits) == 2
    archive_hit = next(h for h in hits if h.evidence == "hunter2xxxx")
    macho_hit = next(h for h in hits if h.evidence == "sk_live_123")
    assert archive_hit.location == "IPA archive"
    assert "unzipping" in archive_hit.description
    assert macho_hit.location == "Mach-O binary"
    assert "strings" in macho_hit.description

    many = {"secrets": [{"source": "archive", "name": "token", "value_preview": "x" * 20} for _ in range(40)]}
    hits_many = _find(check_ios(many), "ios_hardcoded_secret")
    assert len(hits_many) == 30

    assert not _find(check_ios({"secrets": []}), "ios_hardcoded_secret")


def test_check_ios_clean_bundle_produces_zero_findings():
    findings = check_ios({
        "ats": {"NSAllowsArbitraryLoads": False},
        "url_schemes": [],
        "provisioning_files": [],
        "entitlements": [{"get-task-allow": False}],
        "secrets": [],
    })
    assert findings == []


def test_check_ios_handles_completely_empty_metadata_without_crashing():
    assert check_ios({}) == []
