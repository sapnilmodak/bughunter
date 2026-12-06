"""Build shareable evidence summaries from stored scanner findings."""

from typing import Any


# Only these structured fields enter the evidence export. Source code, secret
# snippets, arbitrary metadata, scanner requests, and imported text stay out.
_PROFILES = {
    "sast": ("Static analysis", "Code scanner", ("rule_id", "file", "line"),
             ("Rule", "File", "Line"), "Review the reported code location and the rule's data-flow context."),
    "sca": ("Dependency advisory", "Dependency scanner", ("vulnerability_id", "package", "installed_version"),
            ("Advisory", "Package", "Installed version"), "Review the resolved dependency and its affected version range. Assess runtime reachability separately."),
    "secret": ("Credential pattern", "Secrets scanner", ("rule_id", "file", "line"),
               ("Detector", "File", "Line"), "Review the redacted finding and handle credential rotation in the provider console where applicable."),
    "dockerfile": ("Dockerfile configuration", "Dockerfile linter", ("rule_id", "line"),
                   ("Rule", "Line"), "Review the reported instruction against the approved container build policy."),
    "k8s": ("Kubernetes configuration", "Manifest linter", ("rule_id", "resource_kind", "document_index"),
            ("Rule", "Resource kind", "Document index"), "Review the affected resource and compare its configuration with the deployment policy."),
    "compose": ("Container configuration", "Configuration linter", ("rule_id", "path"),
                ("Rule", "Configuration path"), "Review the configured service and compare its isolation settings with the deployment policy."),
    "image": ("Image package advisory", "Image scanner", ("vulnerability_id", "package", "installed_version"),
              ("Advisory", "Package", "Installed version"), "Review the affected package version in the built image and plan an image rebuild if needed."),
    "cspm": ("Cloud configuration", "Cloud posture scanner", ("rule_id", "resource_type", "path"),
             ("Rule", "Resource type", "Configuration path"), "Review the named configuration in the source template and compare it with the approved cloud policy."),
    "import": ("Imported finding", "External report", ("source_tool", "rule_id"),
               ("Tool", "Rule"), "Open the original report and review the source tool's evidence before recording a disposition."),
}


def scanner_assessment(profile: str, finding: dict[str, Any]) -> dict[str, Any]:
    title, source, fields, labels, next_step = _PROFILES[profile]
    facts: dict[str, str | int] = {}
    for field, label in zip(fields, labels):
        value = finding.get(field)
        if isinstance(value, str) and value.strip():
            facts[label] = value.strip()[:256]
        elif type(value) is int and value >= (1 if field == "line" else 0):
            facts[label] = value

    source_status = "evidence_captured" if len(facts) == len(fields) else "signal_only"
    if profile == "import":
        source_status = "imported_signal"
        summary = "An external scanner reported this finding. Its evidence requires review."
    elif source_status == "evidence_captured":
        summary = "The scanner recorded the facts below. Review them to determine the finding's impact."
    else:
        summary = "The stored finding is missing some of the facts needed for review."
    return {"profile": profile, "title": title, "source": source, "status": source_status,
            "summary": summary, "next_step": next_step, "facts": facts}


def with_scanner_evidence(scan: dict[str, Any], profiles: dict[str, str]) -> dict[str, Any]:
    results = scan.get("results")
    if not isinstance(results, dict):
        return scan
    groups = {}
    for key, profile in profiles.items():
        findings = results.get(key)
        if isinstance(findings, list):
            groups[key] = [
                {**row, "assessment": {
                    **scanner_assessment(profile, row),
                    "finding_ref": f"{scan.get('scan_id', '')}:{key}:{index}",
                }} if isinstance(row, dict) else row
                for index, row in enumerate(findings)
            ]
    return {**scan, "results": {**results, **groups}}
