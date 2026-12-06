"""Flutter: Dart import recovery, and no hardening verdicts on the Dart snapshot."""

from siorf.android_intel import analyze_apk
from siorf.android_intel.flutter import dart_package_imports, is_dart_snapshot
from tests.android_intel.builders import apk, manifest


def test_imports_are_found_beyond_any_string_sample():
    padding = b"".join(b"string%05d\x00" % i for i in range(20000))
    blob = padding + b"\x00package:shop_app/screens/login.dart\x00xxpackage:dio/dio.dart\x00package:not-a-file\x00"
    assert dart_package_imports(blob) == ["package:dio/dio.dart", "package:shop_app/screens/login.dart"]


def test_snapshot_is_recognised_by_file_name_only():
    assert is_dart_snapshot("lib/arm64-v8a/libapp.so")
    assert not is_dart_snapshot("lib/arm64-v8a/libmyapp.so")


def test_shared_engine_reports_imports_and_stays_unsupported():
    report = analyze_apk(apk(manifest(), {"lib/arm64-v8a/libapp.so": b"\x00package:a/b.dart\x00"}))
    assert report["native"]["dart_package_imports"] == ["package:a/b.dart"]
    stage = next(s for s in report["stages"] if s["name"] == "flutter_dart")
    assert stage["status"] == "unsupported" and "1 Dart package" in stage["detail"]
