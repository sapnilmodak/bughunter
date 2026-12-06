"""
Staged Android analysis with per-stage telemetry.

Stage status: passed | partial | failed | skipped | unsupported | timeout.
A scan whose manifest cannot be parsed is "failed" - it has no findings and no
score, so it can never look like a clean result.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Callable, Dict, List, Optional

from siorf.android_intel import permissions as permission_db
from siorf.android_intel import risk, rules
from siorf.android_intel.arsc import ResourceTable
from siorf.android_intel.axml import parse_axml
from siorf.android_intel.dex import analyze_dex
from siorf.android_intel.flutter import dart_package_imports, is_dart_snapshot
from siorf.android_intel.manifest import Manifest, build_manifest
from siorf.android_intel.netsec import analyze_network_security
from siorf.android_intel.safezip import SCAN_DEADLINE, ArchiveError, SafeApk
from siorf.android_intel.signing import analyze_signing

MANIFEST_LIMIT = 16 * 1024 * 1024
RESOURCES_LIMIT = 64 * 1024 * 1024
DEFAULT_DEADLINE_SECONDS = 180.0


class _Stages:
    def __init__(self) -> None:
        self.items: List[Dict[str, Any]] = []

    def add(self, name: str, status: str, detail: str = "", started: Optional[float] = None,
            error: str = "") -> None:
        duration = (time.monotonic() - started) * 1000 if started is not None else 0.0
        self.items.append({"name": name, "status": status, "detail": detail[:500],
                           "error": error[:500], "duration_ms": round(duration, 2)})

    def run(self, name: str, body: Callable[[], "tuple[Any, str, str]"]) -> Any:
        """`body` returns (value, status, detail). Exceptions mark the stage failed."""
        started = time.monotonic()
        try:
            value, status, detail = body()
        except Exception as exc:  # noqa: BLE001 - untrusted input; record, never hide
            self.add(name, "failed", started=started, error=f"{type(exc).__name__}: {exc}")
            return None
        self.add(name, status, detail, started)
        return value


def analyze_apk(
    data: bytes, deadline_seconds: float = DEFAULT_DEADLINE_SECONDS,
    progress: Optional[Callable[[str, float], None]] = None,
) -> Dict[str, Any]:
    started_wall = time.time()
    started = time.monotonic()
    deadline = started + deadline_seconds
    if SCAN_DEADLINE.get() is not None:
        deadline = min(deadline, SCAN_DEADLINE.get())
    stages = _Stages()
    sha256 = hashlib.sha256(data).hexdigest()
    report: Dict[str, Any] = {
        "engine": rules.ENGINE, "engine_version": rules.ENGINE_VERSION,
        "artifact": {"sha256": sha256, "size": len(data), "package_format": "unknown"},
        "manifest": None, "permissions": [], "permission_summary": {}, "components": [],
        "signing": None, "network_security": None, "dex": None, "native": None,
        "findings": [], "rules": [], "risk": None, "limitations": [],
    }

    def notify(stage: str, fraction: float) -> None:
        if progress:
            progress(stage, fraction)

    def finish(status: str, error: str = "") -> Dict[str, Any]:
        report.update(status=status, error=error, stages=stages.items,
                      started_at=started_wall, finished_at=time.time(),
                      duration_ms=round((time.monotonic() - started) * 1000, 2))
        return report

    notify("artifact", 0.05)
    opened = time.monotonic()
    try:
        apk = SafeApk(data)
    except ArchiveError as exc:
        stages.add("artifact", "failed", started=opened, error=str(exc))
        return finish("failed", str(exc))
    names = apk.names
    if "AndroidManifest.xml" not in apk:
        if "base/manifest/AndroidManifest.xml" in apk or "BundleConfig.pb" in apk:
            report["artifact"]["package_format"] = "aab"
            message = "Android App Bundles (protobuf manifest) are not supported; upload an APK."
            stages.add("artifact", "unsupported", message, opened)
        else:
            message = "AndroidManifest.xml is not in the archive; this is not an APK."
            stages.add("artifact", "failed", started=opened, error=message)
        return finish("failed", message)
    report["artifact"]["package_format"] = "apk"
    stages.add("artifact", "partial" if apk.anomalies else "passed",
               f"{len(names)} entries, {len(apk.anomalies)} anomalies", opened)

    notify("resources", 0.1)

    def load_resources() -> "tuple[Any, str, str]":
        if "resources.arsc" not in apk:
            return None, "skipped", "The package has no resources.arsc."
        return ResourceTable(apk.read("resources.arsc", RESOURCES_LIMIT)), "passed", ""

    resources = stages.run("resources", load_resources)

    notify("manifest", 0.2)

    def load_manifest() -> "tuple[Manifest, str, str]":
        manifest = build_manifest(parse_axml(apk.read("AndroidManifest.xml", MANIFEST_LIMIT)), resources)
        detail = f"{len(manifest.components)} components, {len(manifest.uses_permissions)} permissions"
        if manifest.unresolved:
            return manifest, "partial", f"{detail}; {len(manifest.unresolved)} unresolved value(s)"
        return manifest, "passed", detail

    manifest = stages.run("manifest", load_manifest)
    if manifest is None:
        error = stages.items[-1]["error"]
        for name in ("permissions", "signing", "dex", "rules"):
            stages.add(name, "skipped", "Not run because the manifest could not be parsed.")
        return finish("failed", f"Manifest parsing failed: {error}")

    notify("permissions", 0.35)

    def load_permissions() -> "tuple[list, str, str]":
        entries = permission_db.describe(
            manifest.uses_permissions, manifest.target_sdk, manifest.declared_permissions)
        unknown = sum(1 for e in entries if e["source"] == "unknown")
        return entries, "passed", f"{len(entries)} classified, {unknown} not in the platform database"

    permissions = stages.run("permissions", load_permissions) or []

    notify("signing", 0.45)

    def load_signing() -> "tuple[dict, str, str]":
        signing = analyze_signing(data, apk)
        status = "partial" if signing["errors"] or not signing["signed"] else "passed"
        detail = f"schemes: {', '.join(signing['schemes']) or 'none'}; signatures not verified"
        return signing, status, detail

    signing = stages.run("signing", load_signing)

    def load_network() -> "tuple[dict, str, str]":
        network = analyze_network_security(
            apk, manifest.application["network_security_config_ref"], resources)
        status = {"not_configured": "skipped", "analyzed": "passed"}.get(network["status"], "partial")
        return network, status, network["detail"] or network["status"]

    network = stages.run("network_security", load_network) or {
        "status": "unresolved", "detail": "Network security analysis failed.",
        "base_cleartext_permitted": None, "cleartext_domains": [], "pinned_domains": [],
        "user_certificates_trusted": [], "file": None, "reference": None,
    }

    notify("dex", 0.55)

    def load_dex() -> "tuple[Any, str, str]":
        result = analyze_dex(apk, deadline)
        if not result["dex_files"]:
            return result, "skipped", "No classes.dex in the package."
        detail = f"{result['parsed_dex_files']}/{len(result['dex_files'])} DEX, {result['methods_walked']} methods"
        if result["timed_out"]:
            return result, "timeout", detail
        if not result["parsed_dex_files"]:
            raise ValueError("; ".join(result["errors"]))
        if result["errors"] or result["methods_partially_decoded"]:
            return result, "partial", f"{detail}, {result['methods_partially_decoded']} partly decoded"
        return result, "passed", detail

    dex = stages.run("dex", load_dex)

    libraries = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
    flutter = any(n.rsplit("/", 1)[-1] in ("libflutter.so", "libapp.so") for n in libraries)
    report["native"] = {"libraries": libraries[:500], "library_count": len(libraries), "flutter": flutter}
    if libraries:
        stages.add("native", "unsupported", f"{len(libraries)} native libraries were listed but not analyzed here.")
    else:
        stages.add("native", "skipped", "No native libraries.")
    if flutter:
        detail = "Flutter application: compiled Dart code is not analyzed."
        snapshot = next((n for n in libraries if is_dart_snapshot(n)), None)
        if snapshot:
            try:
                imports = dart_package_imports(apk.read(snapshot))
                report["native"]["dart_package_imports"] = imports
                detail += f" {len(imports)} Dart package URI(s) recovered from {snapshot} by string search."
            except ArchiveError as exc:
                detail += f" {snapshot} could not be read: {exc}"
        stages.add("flutter_dart", "unsupported", detail)
        report["limitations"].append("Flutter/Dart AOT code was not analyzed; app logic written in Dart is not covered.")
    stages.add("dynamic", "skipped", "Static analysis only; nothing was executed.")

    notify("rules", 0.85)
    run = None

    def evaluate() -> "tuple[Any, str, str]":
        result = rules.evaluate(sha256, manifest, permissions, network, signing, dex, apk.anomalies)
        statuses = [rule["status"] for rule in result.rules]
        status = "partial" if {"error", "inconclusive"} & set(statuses) else "passed"
        return result, status, f"{len(statuses)} checks, {len(result.findings)} findings"

    run = stages.run("rules", evaluate)
    if run is None:
        return finish("failed", f"Rule evaluation failed: {stages.items[-1]['error']}")

    document = manifest.to_dict()
    for component, entry in zip(manifest.components, document["components"]):
        entry["exposure"] = rules.exposure_status(component)
        entry["protection"] = rules.protection_of(component)
    incomplete = [s["name"] for s in stages.items if s["status"] in ("partial", "failed", "timeout")]
    if libraries:
        incomplete.append("native")
    report.update(
        manifest=document, components=document["components"], permissions=permissions,
        permission_summary=permission_db.summarize(permissions), signing=signing,
        network_security=network, dex=dex, findings=run.findings, rules=run.rules,
        risk=risk.score(run.findings, incomplete),
    )
    report["limitations"] += [
        "Static analysis only; no finding is runtime verified.",
        "APK signatures are described but not cryptographically verified.",
    ]
    if manifest.unresolved:
        report["limitations"].append(f"{len(manifest.unresolved)} manifest value(s) could not be fully resolved.")
    failed = any(s["status"] in ("failed", "timeout") for s in stages.items)
    unresolved = any(s["name"] == "manifest" and s["status"] == "partial" for s in stages.items)
    return finish("partial" if failed or unresolved else "completed")
