"""APK embedded .so selection priority."""

from siorf.binary_analysis.engine import _pick_apk_native_library


def test_pick_prefers_arm64_v8a():
    libs = [
        {"name": "lib/x86/liba.so", "architecture": "x86", "size": 100},
        {"name": "lib/arm64-v8a/libb.so", "architecture": "arm64-v8a", "size": 200},
        {"name": "lib/armeabi-v7a/libc.so", "architecture": "armeabi-v7a", "size": 150},
    ]
    picked = _pick_apk_native_library(libs)
    assert picked is not None
    assert picked["name"] == "lib/arm64-v8a/libb.so"


def test_pick_falls_back_to_first_named():
    libs = [
        {"name": "lib/mips/libm.so", "architecture": "mips", "size": 50},
    ]
    picked = _pick_apk_native_library(libs)
    assert picked["name"] == "lib/mips/libm.so"


def test_pick_empty():
    assert _pick_apk_native_library([]) is None
