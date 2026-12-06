"""
Cross-artifact correlation and risk scoring.
"""

from __future__ import annotations

from typing import Any, Dict, List


class CrossArtifactCorrelator:
    """Correlate metadata, posture, and recursive artifacts into a unified risk view."""

    def correlate(
        self,
        binary_info: Dict[str, Any],
        static_results: Dict[str, Any],
        recursive_artifacts: List[Dict[str, Any]],
        posture: Dict[str, Any],
    ) -> Dict[str, Any]:
        vulnerabilities = static_results.get("vulnerabilities", []) or []
        metadata = binary_info.get("metadata", {}) if isinstance(binary_info.get("metadata"), dict) else {}
        risk_factors: List[str] = []
        tags = sorted(set(binary_info.get("capabilities", []) or []))

        if binary_info.get("urls"):
            risk_factors.append("network_surface")
        if binary_info.get("secrets"):
            risk_factors.append("embedded_secrets")
        if metadata.get("certificates"):
            risk_factors.append("embedded_certificates")
        if recursive_artifacts:
            risk_factors.append("nested_payloads")
        if posture.get("risks"):
            risk_factors.extend(str(item) for item in posture.get("risks", []))

        summary = []
        artifact_type = binary_info.get("artifact_type") or binary_info.get("format")
        if artifact_type == "apk":
            if metadata.get("exported_components") and binary_info.get("native_libraries") and binary_info.get("urls"):
                summary.append("APK mixes exported components, native libraries, and network endpoints")
            if binary_info.get("permissions") and binary_info.get("secrets"):
                summary.append("APK requests privileged permissions and appears to embed secrets")
            if metadata.get("webview_classes") and metadata.get("ssl_signals"):
                summary.append("APK combines WebView surface with TLS override signals")
        if artifact_type in {"firmware", "iso"} and recursive_artifacts:
            summary.append("Container image exposes nested executable or filesystem payloads")
        if metadata.get("fingerprints"):
            summary.append(f"Recovered platform fingerprints: {', '.join(metadata.get('fingerprints', [])[:4])}")
        if recursive_artifacts:
            summary.append(f"Found {len(recursive_artifacts)} embedded child artifacts")

        severity_weights = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        vuln_score = sum(severity_weights.get(str(v.get("severity", "")).lower(), 1) for v in vulnerabilities)
        posture_score = int((1 - float(posture.get("score", 0.0))) * 10)
        overall_risk = vuln_score + posture_score + len(set(risk_factors))

        return {
            "artifact_type": artifact_type,
            "tags": tags,
            "risk_factors": sorted(set(risk_factors)),
            "summary": summary,
            "overall_risk_score": overall_risk,
            "recursive_artifact_count": len(recursive_artifacts),
            "vulnerability_count": len(vulnerabilities),
        }


class TaintAnalyzer:
    """Lightweight source-to-sink inference over metadata and instruction summaries."""

    SOURCE_TAGS = {"network_access", "webview", "dynamic_code_loading", "embedded_secrets"}
    SINK_TAGS = {"process_execution", "dynamic_eval", "macro_execution", "process_injection"}

    def analyze(self, binary_info: Dict[str, Any], static_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        tags = set(binary_info.get("capabilities", []) or [])
        indicators = set(binary_info.get("indicators", []) or [])
        vulnerabilities = static_results.get("vulnerabilities", []) or []
        flows: List[Dict[str, Any]] = []

        if {"network_access", "process_execution"} <= tags:
            flows.append({
                "source": "network_input",
                "sink": "process_execution",
                "risk": "high",
                "description": "Network-driven execution path inferred from artifact capabilities",
            })
        if {"network_access", "dynamic_eval"} <= tags:
            flows.append({
                "source": "network_input",
                "sink": "dynamic_eval",
                "risk": "critical",
                "description": "Network input may reach dynamic evaluation functionality",
            })
        if {"webview", "dynamic_code_loading"} <= tags:
            flows.append({
                "source": "webview_js_bridge",
                "sink": "dynamic_code_loading",
                "risk": "critical",
                "description": "Embedded WebView bridge may reach dynamic code loading behavior",
            })
        if "android_exported_components" in indicators and "storage_access" in tags:
            flows.append({
                "source": "intent_extras",
                "sink": "file_write",
                "risk": "high",
                "description": "Exported Android components with storage access can widen file-write attack surface",
            })
        if "embedded_secrets" in tags and "process_execution" in tags:
            flows.append({
                "source": "credential_material",
                "sink": "process_execution",
                "risk": "high",
                "description": "Embedded secrets combined with process execution can enable privileged abuse chains",
            })
        if any(v.get("type") == "dangerous_function_call" for v in vulnerabilities) and "network_access" in tags:
            flows.append({
                "source": "network_input",
                "sink": "dangerous_native_call",
                "risk": "critical",
                "description": "Native dangerous call combined with network reachability suggests exploitability path",
            })
        return flows
