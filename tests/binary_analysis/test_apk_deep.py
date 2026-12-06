"""Deep APK analysis: attack-surface map, exhaustive secret/endpoint scan,
native overflow-surface inventory. Pure, synthetic zips."""

import io
import unittest
import zipfile

from siorf.binary_analysis.parsers.apk_deep import (
    build_attack_surface, exhaustive_scan, native_inventory,
    extract_deeplinks, exported_triggers, firebase_config,
    classify_endpoints, secret_summary, detect_trackers,
)

GOOGLE_KEY = "AIza01234567890123456789012345678901234"
AWS_KEY = "AKI\x41IOSFODNN7EXAMPLE"


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
    buf.seek(0)
    return zipfile.ZipFile(buf)


class TestAttackSurface(unittest.TestCase):
    def test_exported_unguarded_and_deeplink_and_flags(self):
        manifest = {
            "exported_components": ["com.app.PublicActivity", "com.app.GuardedSvc"],
            "component_permissions": {"com.app.GuardedSvc": "android.permission.BIND_X"},
            "intent_filters": ["android.intent.action.VIEW", "android.intent.category.BROWSABLE"],
            "providers": ["com.app.LeakyProvider"],
            "permissions": ["android.permission.READ_SMS", "android.permission.INTERNET"],
            "debuggable": True, "allow_backup": True, "uses_cleartext_traffic": False,
        }
        a = build_attack_surface(manifest, {"certificate_pinning": False}, [{"class": "WV", "method": "m"}])
        self.assertEqual(a["overall_risk"], "high")
        pub = next(e for e in a["exported_entry_points"] if e["component"].endswith("PublicActivity"))
        self.assertFalse(pub["permission_guarded"])
        self.assertEqual(pub["risk"], "high")
        guarded = next(e for e in a["exported_entry_points"] if e["component"].endswith("GuardedSvc"))
        self.assertTrue(guarded["permission_guarded"])
        self.assertTrue(a["deeplink_capable"])
        self.assertTrue(a["webview_js_bridge"]["exposed"])
        self.assertIn("com.app.LeakyProvider", a["exported_content_providers"])
        self.assertIn("android.permission.READ_SMS", a["dangerous_permissions"])
        self.assertTrue(any(f["flag"] == "debuggable" for f in a["dangerous_flags"]))


class TestExhaustiveScan(unittest.TestCase):
    def test_secrets_and_endpoints_across_all_entries(self):
        z = _zip({
            "assets/google-services.json": '{"api_key":[{"current_key":"%s"}],"url":"https://api.papa.test/v1"}' % GOOGLE_KEY,
            "lib/arm64-v8a/libfoo.so": b"\x7fELF\x00\x00" + AWS_KEY.encode() + b"\x00https://c2.evil.test/beacon\x00",
            "res/raw/config.txt": "backend=https://backend.papa.test/api",
        })
        out = exhaustive_scan(z)
        kinds = {s["kind"] for s in out["secrets"]}
        self.assertIn("google_api_key", kinds)
        self.assertIn("aws_access_key_id", kinds)
        self.assertTrue(any("api.papa.test" in u for u in out["endpoints"]))
        self.assertTrue(any("c2.evil.test" in u for u in out["endpoints"]))
        self.assertGreaterEqual(out["entries_scanned"], 3)
        # redacted, never the full secret
        for s in out["secrets"]:
            self.assertNotIn(GOOGLE_KEY, s["redacted"])


class TestNativeInventory(unittest.TestCase):
    def test_unsafe_imports_flagged(self):
        z = _zip({
            "lib/armeabi-v7a/libnative.so": b"\x7fELF" + b"\x00strcpy\x00sprintf\x00safe_fn\x00" + b"A" * 20,
            "classes.dex": b"dex\n035\x00",  # not a .so, ignored
        })
        inv = native_inventory(z)
        self.assertEqual(len(inv), 1)
        self.assertEqual(inv[0]["lib"], "lib/armeabi-v7a/libnative.so")
        self.assertIn("strcpy", inv[0]["unsafe_imports"])
        self.assertIn("sprintf", inv[0]["unsafe_imports"])
        self.assertTrue(inv[0]["overflow_surface"])


class TestDeeper(unittest.TestCase):
    _REPORT = {
        "components": [
            {"name": "com.app.DeepActivity", "exported": True, "type": "activity",
             "intent_filters": [{"actions": ["android.intent.action.VIEW"],
                                 "categories": ["android.intent.category.BROWSABLE"],
                                 "data": [{"scheme": "myapp", "host": "pay", "path": "/confirm"}]}]},
            {"name": "com.app.Svc", "exported": True, "type": "service",
             "intent_filters": [{"actions": ["com.app.ACTION_RUN"], "categories": [], "data": []}]},
        ],
    }
    _MANIFEST = {"exported_components": ["com.app.DeepActivity", "com.app.Svc"],
                 "component_permissions": {}, "component_types": {"com.app.DeepActivity": "activity", "com.app.Svc": "service"}}

    def test_deeplinks(self):
        dl = extract_deeplinks(self._REPORT, "com.app")
        uris = {d["uri"] for d in dl}
        self.assertIn("myapp://pay/confirm", uris)
        self.assertTrue(next(d for d in dl if d["uri"] == "myapp://pay/confirm")["web_reachable"])

    def test_exported_triggers_adb_hint(self):
        tr = exported_triggers(self._REPORT, self._MANIFEST, "com.app")
        svc = next(t for t in tr if t["component"] == "com.app.Svc")
        self.assertIn("am start-service -n com.app/com.app.Svc", svc["adb_hint"])
        self.assertIn("com.app.ACTION_RUN", svc["accepted_actions"])

    def test_firebase_config(self):
        z = _zip({"assets/google-services.json": '{"project_info":{"project_id":"p-123","firebase_url":"https://p-123.firebaseio.com","storage_bucket":"p-123.appspot.com"}}'})
        fb = firebase_config(z)
        self.assertEqual(fb["project_id"], "p-123")
        self.assertEqual(fb["database_url"], "https://p-123.firebaseio.com")
        self.assertEqual(fb["open_db_check"], "https://p-123.firebaseio.com/.json")

    def test_classify_endpoints(self):
        c = classify_endpoints(["http://insecure.test/a", "https://secure.test/b", "https://secure.test/c"])
        self.assertEqual(c["cleartext_count"], 1)
        self.assertEqual(c["host_count"], 2)

    def test_secret_summary(self):
        s = secret_summary([{"kind": "private_key"}, {"kind": "generic:apikey"}, {"kind": "aws_access_key_id"}])
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["high_severity"], 2)

    def test_detect_trackers(self):
        t = detect_trackers(["com/google/firebase/FirebaseApp", "com/facebook/Foo", "com/app/Own"])
        sdks = {x["sdk"] for x in t}
        self.assertIn("Firebase", sdks)
        self.assertIn("Facebook SDK", sdks)


if __name__ == "__main__":
    unittest.main()
