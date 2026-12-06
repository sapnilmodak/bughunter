"""
Deep APK analysis helpers (pure, bounded, read-only) that turn the APK parser's
structured facts into the two things an operator actually asks for:

1. attack_surface - a consolidated "where could an attacker reach / what could
   leak" map: exported entry points, deeplink-capable components, WebView
   JS-bridge exposure, and the dangerous manifest flags, each with a reason and
   a coarse risk rating. Defensive: it only summarises what the manifest/dex
   already told us.
2. exhaustive_scan - scans EVERY archive entry (not a 120-entry sample) plus the
   printable strings inside .dex and .so, for provider-format secrets and
   network endpoints the sampled pass can miss.
3. native_inventory - per .so, a strings sample and the memory-unsafe libc
   imports (strcpy/gets/sprintf/system/...) that indicate overflow surface.
   This FEEDS the gated binary-analysis exploit engine; it performs no exploit.

Everything here is read-only and size-capped; no decompiler or subprocess.
"""

from __future__ import annotations

import re
import zipfile
from typing import Any, Dict, List

from siorf.recon.js_extract import extract_secrets_from_js

_MAX_ENTRIES = 4000
_MAX_ENTRY_BYTES = 3 * 1024 * 1024
_MAX_SO = 24
_PRINTABLE = re.compile(rb"[\x20-\x7e]{5,}")
_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
_UNSAFE_IMPORTS = (
    "strcpy", "strcat", "gets", "sprintf", "vsprintf", "scanf", "sscanf",
    "system", "popen", "execve", "execl", "memcpy", "alloca", "realpath",
)
_DANGEROUS_PERMS = {
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS", "android.permission.READ_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA", "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.READ_CALL_LOG",
    "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.SYSTEM_ALERT_WINDOW",
}


# Known third-party SDK / tracker class-path prefixes (slash form in dex).
_TRACKERS = {
    "com/google/firebase": "Firebase", "com/google/android/gms": "Google Play Services",
    "com/facebook": "Facebook SDK", "com/crashlytics": "Crashlytics",
    "io/branch": "Branch", "com/appsflyer": "AppsFlyer", "com/adjust/sdk": "Adjust",
    "com/flurry": "Flurry", "com/amplitude": "Amplitude", "com/mixpanel": "Mixpanel",
    "com/onesignal": "OneSignal", "com/mopub": "MoPub", "com/unity3d/ads": "Unity Ads",
    "com/applovin": "AppLovin", "com/google/ads": "Google Ads", "com/segment": "Segment",
    "com/bugsnag": "Bugsnag", "io/sentry": "Sentry", "com/newrelic": "New Relic",
}


def extract_deeplinks(report: Dict[str, Any], package: str) -> List[Dict[str, Any]]:
    """Real deeplink URIs (scheme://host/path) an attacker or a web page can use
    to reach the app, from each component's intent-filter <data>."""
    out: List[Dict[str, Any]] = []
    seen = set()
    for comp in (report.get("components") or []):
        if not isinstance(comp, dict):
            continue
        name = comp.get("name")
        exported = bool(comp.get("exported")) or comp.get("exposure") in ("exported", "exported_via_intent_filter")
        for flt in (comp.get("intent_filters") or []):
            cats = flt.get("categories") or []
            acts = flt.get("actions") or []
            browsable = "android.intent.category.BROWSABLE" in cats
            view = "android.intent.action.VIEW" in acts
            for d in (flt.get("data") or []):
                scheme = d.get("scheme")
                if not scheme:
                    continue
                host = d.get("host") or ""
                path = d.get("path") or d.get("pathPrefix") or d.get("pathPattern") or ""
                uri = f"{scheme}://{host}{path}"
                if uri in seen:
                    continue
                seen.add(uri)
                out.append({
                    "uri": uri, "scheme": scheme, "host": host, "component": name,
                    "browsable": browsable, "web_reachable": browsable and view,
                    "exported": exported,
                })
    return out[:200]


def exported_triggers(report: Dict[str, Any], manifest_info: Dict[str, Any], package: str) -> List[Dict[str, Any]]:
    """For each exported component, how an attacker triggers it (adb am hint +
    accepted actions) - the concrete 'kaise access karega' answer."""
    exported = set(manifest_info.get("exported_components") or [])
    guards = manifest_info.get("component_permissions") or {}
    types = manifest_info.get("component_types") or {}
    out: List[Dict[str, Any]] = []
    for comp in (report.get("components") or []):
        if not isinstance(comp, dict) or comp.get("name") not in exported:
            continue
        name = comp.get("name")
        actions = sorted({a for flt in (comp.get("intent_filters") or []) for a in (flt.get("actions") or [])})
        kind = types.get(name) or comp.get("type") or "activity"
        verb = {"activity": "start-activity", "service": "start-service", "receiver": "broadcast"}.get(kind, "start")
        action_arg = f" -a {actions[0]}" if actions else ""
        out.append({
            "component": name, "type": kind, "permission_guarded": name in guards,
            "accepted_actions": actions[:8],
            "adb_hint": f"adb shell am {verb} -n {package}/{name}{action_arg}",
        })
    return out[:120]


def firebase_config(zip_file: zipfile.ZipFile) -> Dict[str, Any]:
    """Pull Firebase/google-services config (project, DB URL, storage bucket) -
    a common real leak; an open DB/bucket is directly abusable."""
    import json as _json
    for name in zip_file.namelist():
        base = name.rsplit("/", 1)[-1].lower()
        if base not in ("google-services.json", "googleservice-info.plist"):
            continue
        try:
            raw = zip_file.read(name)[:_MAX_ENTRY_BYTES].decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001
            continue
        info: Dict[str, Any] = {"source": name}
        try:
            data = _json.loads(raw)
            proj = (data.get("project_info") or {})
            info["project_id"] = proj.get("project_id")
            info["database_url"] = proj.get("firebase_url")
            info["storage_bucket"] = proj.get("storage_bucket")
        except Exception:  # noqa: BLE001
            for key in ("project_id", "firebaseURL", "DATABASE_URL", "STORAGE_BUCKET"):
                m = re.search(key + r"['\"]?\s*[:=]\s*['\"]([^'\"]+)", raw)
                if m:
                    info[key.lower()] = m.group(1)
        info["open_db_check"] = (info.get("database_url") or "") + "/.json" if info.get("database_url") else None
        return info
    return {}


def classify_endpoints(endpoints: List[str]) -> Dict[str, Any]:
    """Split discovered endpoints: cleartext (http) vs TLS, unique hosts."""
    from urllib.parse import urlparse
    cleartext, hosts = [], set()
    for u in endpoints:
        try:
            p = urlparse(u)
        except ValueError:
            continue
        if p.hostname:
            hosts.add(p.hostname)
        if p.scheme == "http":
            cleartext.append(u)
    return {"total": len(endpoints), "cleartext": cleartext[:100],
            "cleartext_count": len(cleartext), "unique_hosts": sorted(hosts)[:200], "host_count": len(hosts)}


def secret_summary(secrets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Group secrets by kind + count the high-severity ones (private keys, live
    cloud keys, tokens)."""
    high_kinds = {"private_key", "aws_access_key_id", "stripe_live_secret", "github_token",
                  "github_fine_grained_pat", "slack_token", "google_oauth_secret", "sendgrid_key", "openai_key"}
    by_kind: Dict[str, int] = {}
    high = 0
    for s in secrets:
        k = s.get("kind", "?")
        by_kind[k] = by_kind.get(k, 0) + 1
        if k in high_kinds:
            high += 1
    return {"total": len(secrets), "by_kind": by_kind, "high_severity": high}


def detect_trackers(dex_classes: List[str]) -> List[Dict[str, Any]]:
    """Known third-party SDKs/trackers present (by class-path prefix)."""
    found: Dict[str, str] = {}
    for cls in (dex_classes or []):
        norm = str(cls).replace(".", "/").lstrip("L")
        for prefix, label in _TRACKERS.items():
            if norm.startswith(prefix):
                found[label] = prefix
    return [{"sdk": label, "prefix": prefix} for label, prefix in sorted(found.items())]


def _strings(data: bytes, cap: int = 4000) -> List[str]:
    out: List[str] = []
    for m in _PRINTABLE.finditer(data):
        out.append(m.group(0).decode("utf-8", errors="ignore"))
        if len(out) >= cap:
            break
    return out


def build_attack_surface(
    manifest_info: Dict[str, Any],
    network_probe: Dict[str, Any],
    webview_bridge_calls: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Consolidated exposure map from already-parsed manifest facts."""
    exported = list(manifest_info.get("exported_components") or [])
    comp_perms = manifest_info.get("component_permissions") or {}
    intent_tokens = {str(t).lower() for t in (manifest_info.get("intent_filters") or [])}
    providers = list(manifest_info.get("providers") or [])

    entry_points: List[Dict[str, Any]] = []
    for name in exported:
        unguarded = name not in comp_perms
        entry_points.append({
            "component": name,
            "permission_guarded": not unguarded,
            "risk": "high" if unguarded else "medium",
            "reason": "Exported and reachable by any app with no permission guard."
                      if unguarded else "Exported but guarded by a permission.",
        })

    # Deeplink capability: a VIEW + BROWSABLE intent filter is a web/other-app
    # reachable entry point.
    deeplink_capable = ("android.intent.action.view" in intent_tokens
                        and "android.intent.category.browsable" in intent_tokens)

    flags = []
    for key, label, risk in (
        ("debuggable", "Debuggable build (android:debuggable=true)", "high"),
        ("allow_backup", "ADB backup allowed (android:allowBackup=true)", "medium"),
        ("uses_cleartext_traffic", "Cleartext HTTP permitted", "medium"),
    ):
        if manifest_info.get(key):
            flags.append({"flag": key, "label": label, "risk": risk})

    dangerous = sorted(set(manifest_info.get("permissions") or []) & _DANGEROUS_PERMS)
    webview_exposed = bool(webview_bridge_calls)

    def _score() -> str:
        if any(e["risk"] == "high" for e in entry_points) or webview_exposed or any(f["risk"] == "high" for f in flags):
            return "high"
        if entry_points or deeplink_capable or flags or dangerous:
            return "medium"
        return "low"

    return {
        "overall_risk": _score(),
        "exported_entry_points": entry_points,
        "exported_count": len(entry_points),
        "exported_content_providers": providers,
        "deeplink_capable": deeplink_capable,
        "webview_js_bridge": {
            "exposed": webview_exposed,
            "bridge_calls": webview_bridge_calls[:50],
            "reason": "A JavaScript bridge lets page content call app code; audit @JavascriptInterface methods." if webview_exposed else "",
        },
        "dangerous_permissions": dangerous,
        "dangerous_flags": flags,
        "certificate_pinning": bool(network_probe.get("certificate_pinning")),
        "notes": [
            "Review every exported, unguarded entry point for input it trusts (IPC, extras, URIs).",
            "Content providers can expose SQL injection / path traversal if not scoped.",
        ],
    }


def exhaustive_scan(zip_file: zipfile.ZipFile) -> Dict[str, Any]:
    """Scan EVERY entry + printable strings in dex/.so for provider secrets and
    network endpoints. De-duplicated; value previews are redacted by the scanner."""
    secrets: List[Dict[str, Any]] = []
    seen_secret = set()
    urls: set = set()
    scanned = 0
    names = zip_file.namelist()[:_MAX_ENTRIES]
    for name in names:
        try:
            info = zip_file.getinfo(name)
            if info.is_dir() or info.file_size > _MAX_ENTRY_BYTES:
                continue
            raw = zip_file.read(name)
        except Exception:  # noqa: BLE001
            continue
        scanned += 1
        # Binary (dex/.so/arsc) -> printable strings; text -> as-is.
        if name.endswith((".dex", ".so", ".arsc", ".bin", ".odex")) or b"\x00" in raw[:256]:
            blob = "\n".join(_strings(raw))
        else:
            blob = raw.decode("utf-8", errors="ignore")
        for s in extract_secrets_from_js(blob, source=name, include_generic=False):
            key = (s.kind, s.redacted)
            if key not in seen_secret:
                seen_secret.add(key)
                secrets.append({"kind": s.kind, "redacted": s.redacted, "source": name, "confidence": s.confidence})
        for u in _URL_RE.findall(blob):
            urls.add(u[:200])
        if len(secrets) >= 300 and len(urls) >= 1000:
            break
    return {
        "secrets": secrets[:300],
        "endpoints": sorted(urls)[:1000],
        "entries_scanned": scanned,
        "entries_total": len(names),
    }


def native_inventory(zip_file: zipfile.ZipFile) -> List[Dict[str, Any]]:
    """Per .so: memory-unsafe libc imports (overflow surface) + a strings sample.
    This is the surface that FEEDS the gated exploit/shellcode engine."""
    out: List[Dict[str, Any]] = []
    so_names = [n for n in zip_file.namelist() if n.startswith("lib/") and n.endswith(".so")][:_MAX_SO]
    for name in so_names:
        try:
            info = zip_file.getinfo(name)
            if info.file_size > _MAX_ENTRY_BYTES:
                out.append({"lib": name, "note": "skipped (too large)", "unsafe_imports": [], "strings_sample": []})
                continue
            raw = zip_file.read(name)
        except Exception:  # noqa: BLE001
            continue
        strings = _strings(raw, cap=6000)
        present = sorted({imp for imp in _UNSAFE_IMPORTS if any(imp == s or s.startswith(imp) for s in strings)})
        out.append({
            "lib": name,
            "size": info.file_size,
            "unsafe_imports": present,
            "overflow_surface": bool(present),
            "strings_sample": [s for s in strings if len(s) >= 8][:40],
        })
    return out
