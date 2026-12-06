"""Regression test: when a stored analysis's vulnerabilities array mixes a
tier-less (legacy) entry with an already-tiered metadata finding, both used
to survive into the response - the stale one (old wording) plus a freshly
regenerated one (current wording) for the same underlying signal. Found
live on a real analysis while verifying the webview-bridge evidence fix:
two 'webview_bridge_exposure' entries, one with evidence.artifact_type=""
(the exact reported bug) and one with the fixed evidence - both present at
once. recover_vulnerabilities() must discard the whole stored array when
any legacy entry is present, not just the tier-less ones, and regenerate
once.
"""
from siorf.binary_analysis.findings import recover_vulnerabilities


def test_legacy_entry_triggers_full_regeneration_not_partial_keep():
    static_results = {
        "vulnerabilities": [
            # Legacy, tier-less entry (old scanner version).
            {"type": "old_style_finding", "address": 0, "severity": "low", "description": "no tier"},
            # Already-tiered entry with STALE wording/evidence - must be
            # discarded, not kept alongside a freshly regenerated one.
            {
                "type": "webview_bridge_exposure", "address": 0, "severity": "medium",
                "description": "WebView JavaScript bridge (addJavascriptInterface) is used",
                "evidence": {"indicator": "webview_js_bridge", "artifact_type": "", "source": "artifact_metadata"},
                "confidence_tier": "needs_review",
            },
        ],
    }
    results = {
        "binary_info": {
            "artifact_type": "apk",
            "indicators": ["webview_js_bridge"],
            "capabilities": [],
            "metadata": {},
        },
    }
    recovered = recover_vulnerabilities(results, static_results, instruction_heuristics_trusted=False)

    webview = [v for v in recovered if v.get("type") == "webview_bridge_exposure"]
    assert len(webview) == 1, f"expected exactly one regenerated finding, got {webview}"
    assert webview[0]["evidence"]["artifact_type"] == "apk"  # fresh, current-code evidence, not the stale ""


def test_no_legacy_entries_keeps_existing_tiered_findings_as_is():
    static_results = {
        "vulnerabilities": [
            {
                "type": "android_debuggable", "address": 0, "severity": "high",
                "description": "AndroidManifest sets android:debuggable=true",
                "evidence": {"indicator": "android_debuggable", "artifact_type": "apk"},
                "confidence_tier": "confirmed",
            },
        ],
    }
    results = {"binary_info": {"artifact_type": "apk", "indicators": [], "capabilities": [], "metadata": {}}}
    recovered = recover_vulnerabilities(results, static_results, instruction_heuristics_trusted=False)
    assert any(v.get("type") == "android_debuggable" for v in recovered)
