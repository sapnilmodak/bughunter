"""Regression tests for GAP-01/02/03 from the user's Mobile Security Analysis
review: the manifest parser used to fall back to "every activity/service/
receiver/provider is exported" whenever structured android:exported
resolution came up empty, flooding findings with library-internal
components (FirebaseInitProvider, GoogleApiActivity, content providers,
...) that are never exported by default. It also reported every exported
component at the same severity regardless of whether a permission guard
was present.
"""
import asyncio

from siorf.binary_analysis.parsers.apk_parser import APKParser
from tests.android_intel.builders import El, apk, manifest


def test_no_exported_fallback_when_nothing_is_exported():
    """Components that are not exported are never listed as exported, and an
    unparsable manifest yields no components rather than guesses from strings."""
    closed = manifest(components=[El("activity", {"name": ".MainActivity", "exported": False}),
                                  El("provider", {"name": ".InitProvider", "authorities": "a"})])
    data = asyncio.run(APKParser().parse(apk(closed)))
    assert data.activities and data.metadata["exported_components"] == []
    assert data.metadata["exported_status_undetermined"] is False

    broken = asyncio.run(APKParser().parse(apk(b"exported true com.example.MainActivity")))
    assert broken.activities == [] and broken.metadata["exported_components"] == []


def test_mobile_rules_severity_differs_for_guarded_vs_unguarded_components():
    from siorf.mobile.rules import check_android

    parsed = {
        "permissions": [],
        "metadata": {
            "exported_components": ["com.example.OpenComponent", "com.example.GuardedService", "com.example.OpenProvider"],
            "component_types": {
                "com.example.OpenComponent": "activity",
                "com.example.GuardedService": "service",
                "com.example.OpenProvider": "provider",
            },
            "component_permissions": {
                "com.example.GuardedService": "android.permission.BIND_JOB_SERVICE",
            },
        },
    }
    findings = check_android(parsed)
    by_location = {f.location: f for f in findings if f.rule_id.startswith("android_exported_component")}

    assert by_location["com.example.OpenComponent"].severity == "medium"
    assert by_location["com.example.OpenComponent"].rule_id == "android_exported_component"

    assert by_location["com.example.GuardedService"].severity == "low"
    assert by_location["com.example.GuardedService"].rule_id == "android_exported_component_guarded"
    assert "BIND_JOB_SERVICE" in by_location["com.example.GuardedService"].evidence

    # Unguarded content provider is the highest-impact case -> high, not medium.
    assert by_location["com.example.OpenProvider"].severity == "high"


def test_mobile_rules_reports_undetermined_status_distinctly_from_no_findings():
    from siorf.mobile.rules import check_android

    parsed = {
        "permissions": [],
        "metadata": {
            "exported_components": [],
            "exported_status_undetermined": True,
        },
    }
    findings = check_android(parsed)
    undetermined = [f for f in findings if f.rule_id == "android_exported_status_undetermined"]
    assert len(undetermined) == 1
    assert undetermined[0].severity == "info"


def test_mobile_rules_clean_manifest_produces_no_exposure_findings():
    from siorf.mobile.rules import check_android

    parsed = {"permissions": [], "metadata": {"exported_components": [], "exported_status_undetermined": False}}
    findings = check_android(parsed)
    assert not [f for f in findings if f.category == "exposure"]


def test_special_access_permissions_reported_separately_from_dangerous():
    from siorf.mobile.rules import check_android

    parsed = {
        "permissions": ["android.permission.SCHEDULE_EXACT_ALARM", "android.permission.CAMERA"],
        "metadata": {},
    }
    findings = check_android(parsed)
    special = [f for f in findings if f.rule_id == "android_special_access_permissions_requested"]
    dangerous = [f for f in findings if f.rule_id == "android_dangerous_permissions_requested"]
    assert len(special) == 1 and "SCHEDULE_EXACT_ALARM" in special[0].evidence
    assert len(dangerous) == 1 and "CAMERA" in dangerous[0].evidence
