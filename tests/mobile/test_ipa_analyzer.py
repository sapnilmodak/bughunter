"""
Deep tests for siorf.mobile.ipa_analyzer against realistic, constructed
fake IPA (zip) archives - real zipfile/plistlib parsing, no mocking of the
parser internals.
"""

import zipfile

import pytest

from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.mobile import ipa_analyzer

from tests.mobile.ipa_fixtures import (
    build_ipa_bytes,
    build_macho_bytes,
)


@pytest.mark.asyncio
async def test_analyze_extracts_bundle_identifier_and_version():
    ipa_bytes = build_ipa_bytes(bundle_id="com.acme.rocket", version="9.9.1")

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert metadata["package_identifier"] == "com.acme.rocket"
    assert metadata["version"] == "9.9.1"
    bundle = metadata.get("bundle") or {}
    assert bundle.get("identifier") == "com.acme.rocket"
    assert bundle.get("version") == "9.9.1"
    assert bundle.get("display_name") == "TestApp"


@pytest.mark.asyncio
async def test_analyze_handles_binary_plist_transparently():
    """plistlib.loads must handle bplist00 as transparently as XML."""
    ipa_bytes = build_ipa_bytes(bundle_id="com.acme.binaryplist", binary_plist=True)

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert metadata["package_identifier"] == "com.acme.binaryplist"


@pytest.mark.asyncio
async def test_analyze_extracts_url_schemes():
    ipa_bytes = build_ipa_bytes(url_schemes=["acmeapp", "acmeapp-auth"])

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert set(metadata.get("url_schemes", [])) == {"acmeapp", "acmeapp-auth"}
    assert "custom_url_scheme" in metadata.get("capabilities", [])


@pytest.mark.asyncio
async def test_analyze_extracts_ats_settings():
    ipa_bytes = build_ipa_bytes(ats={"NSAllowsArbitraryLoads": True})

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert metadata.get("ats", {}).get("NSAllowsArbitraryLoads") is True
    assert "ats_allows_arbitrary_loads" in metadata.get("indicators", [])


@pytest.mark.asyncio
async def test_analyze_extracts_entitlements():
    ipa_bytes = build_ipa_bytes(entitlements={"get-task-allow": True, "com.apple.developer.foo": "bar"})

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    entitlement_docs = metadata.get("entitlements") or []
    assert len(entitlement_docs) == 1
    assert entitlement_docs[0]["get-task-allow"] is True
    assert metadata.get("entitlement_files")


@pytest.mark.asyncio
async def test_analyze_extracts_provisioning_and_team_identifier():
    ipa_bytes = build_ipa_bytes(include_provisioning=True, team_identifier="TEAM99XYZ")

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert metadata.get("provisioning_files")
    assert metadata.get("team_identifier") == "TEAM99XYZ"


@pytest.mark.asyncio
async def test_analyze_without_provisioning_has_no_team_identifier():
    ipa_bytes = build_ipa_bytes(include_provisioning=False)

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert not metadata.get("provisioning_files")
    assert metadata.get("team_identifier") is None


@pytest.mark.asyncio
async def test_analyze_counts_frameworks():
    ipa_bytes = build_ipa_bytes()

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    # build_ipa_bytes always adds one Frameworks/Dummy.framework/Dummy entry.
    assert metadata.get("framework_count") == 1


@pytest.mark.asyncio
async def test_analyze_locates_and_parses_main_executable():
    ipa_bytes = build_ipa_bytes(app_name="RocketApp")

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert metadata.get("main_executable") == "Payload/RocketApp.app/RocketApp"
    macho_metadata = metadata.get("macho_metadata")
    assert macho_metadata is not None
    assert macho_metadata.get("cputype") is not None
    assert metadata.get("macho_capabilities")
    assert "native_executable" in metadata["macho_capabilities"]


@pytest.mark.asyncio
async def test_analyze_finds_main_executable_without_extension_when_cfbundleexecutable_mismatched(monkeypatch):
    """
    Exercise the no-extension fallback path in _find_main_executable: build an
    IPA whose Info.plist CFBundleExecutable doesn't match any file in the zip
    (e.g. plist read failed/renamed), so the analyzer must fall back to the
    single no-suffix direct child of the .app directory.
    """
    from tests.mobile.ipa_fixtures import build_info_plist
    import io as _io
    import zipfile as _zipfile

    buf = _io.BytesIO()
    with _zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "Payload/Weird.app/Info.plist",
            build_info_plist(bundle_id="com.acme.weird", executable="DoesNotExistOnDisk"),
        )
        # Actual executable file has a different name than CFBundleExecutable.
        zf.writestr("Payload/Weird.app/ActualBinary", build_macho_bytes())

    metadata = await ipa_analyzer.analyze(buf.getvalue())

    assert metadata.get("main_executable") == "Payload/Weird.app/ActualBinary"


@pytest.mark.asyncio
async def test_analyze_binary_level_secrets_tagged_macho_and_archive_level_tagged_archive():
    macho_extra_strings = [
        b'api_key: "sk_liv\x65_binaryEXTRA123"',
    ]
    ipa_bytes = build_ipa_bytes(
        macho_extra_strings=macho_extra_strings,
        extra_files={
            "Payload/TestApp.app/config.json": b'{"password": "archiveSecretValue1"}',
        },
    )

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    secrets = metadata.get("secrets", [])
    sources = {s.get("source") for s in secrets}
    assert "archive" in sources
    assert "macho_binary" in sources
    # Archive-level secrets must never be mislabeled as coming from the binary.
    archive_secrets = [s for s in secrets if s["source"] == "archive"]
    macho_secrets = [s for s in secrets if s["source"] == "macho_binary"]
    assert any("password" in s["name"].lower() for s in archive_secrets)
    assert any("api_key" in s["name"].lower() or "api" in s["name"].lower() for s in macho_secrets)


@pytest.mark.asyncio
async def test_analyze_merges_urls_from_archive_and_macho():
    ipa_bytes = build_ipa_bytes(
        macho_extra_strings=[b"https://macho-only.example.com/path"],
        extra_files={
            "Payload/TestApp.app/config.json": b'{"endpoint": "https://archive-only.example.com"}',
        },
    )

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    urls = metadata.get("urls", [])
    assert any("macho-only.example.com" in u for u in urls)
    assert any("archive-only.example.com" in u for u in urls)


@pytest.mark.asyncio
async def test_analyze_missing_info_plist_does_not_crash_and_yields_unknown_identifier():
    ipa_bytes = build_ipa_bytes(include_info_plist=False)

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert metadata["package_identifier"] == "unknown"
    assert metadata["version"] == ""
    # With no Info.plist, CFBundleExecutable can't be read, but the
    # no-extension fallback in _find_main_executable should still locate the
    # Mach-O binary since it's the only extensionless direct child.
    assert metadata.get("main_executable") == "Payload/TestApp.app/TestApp"


@pytest.mark.asyncio
async def test_analyze_missing_executable_leaves_main_executable_unset():
    ipa_bytes = build_ipa_bytes(include_macho=False)

    metadata = await ipa_analyzer.analyze(ipa_bytes)

    assert metadata.get("main_executable") is None
    assert metadata.get("macho_metadata") is None


@pytest.mark.asyncio
async def test_analyze_corrupt_zip_raises_binary_parse_error():
    with pytest.raises(BinaryParseError):
        await ipa_analyzer.analyze(build_ipa_bytes(corrupt_zip=True))


@pytest.mark.asyncio
async def test_analyze_malformed_macho_binary_degrades_gracefully_without_crashing():
    """
    A main-executable entry that is too short to be a valid Mach-O header
    must not crash the whole IPA analysis - _parse_macho raises
    BinaryParseError for undersized input, and ipa_analyzer.analyze must
    catch that (broad except) and degrade to "no binary-level findings".

    main_executable must still be reported (the file was correctly located
    even though parsing it failed) - only the macho_* derived fields are
    absent.
    """
    import io as _io
    import zipfile as _zipfile
    from tests.mobile.ipa_fixtures import build_info_plist

    buf = _io.BytesIO()
    with _zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "Payload/Broken.app/Info.plist",
            build_info_plist(bundle_id="com.acme.broken", executable="Broken"),
        )
        zf.writestr("Payload/Broken.app/Broken", b"\x00\x01")  # too small for a Mach-O header

    metadata = await ipa_analyzer.analyze(buf.getvalue())

    assert metadata["package_identifier"] == "com.acme.broken"
    assert metadata.get("main_executable") == "Payload/Broken.app/Broken"
    assert metadata.get("macho_metadata") is None
    assert metadata.get("macho_capabilities") is None


@pytest.mark.asyncio
async def test_analyze_multiple_app_dirs_picks_the_dot_app_directory():
    """Payload/ can only sensibly contain one .app, but guard the sort/filter logic."""
    import io as _io
    import zipfile as _zipfile
    from tests.mobile.ipa_fixtures import build_info_plist

    buf = _io.BytesIO()
    with _zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "Payload/Main.app/Info.plist",
            build_info_plist(bundle_id="com.acme.main", executable="Main"),
        )
        zf.writestr("Payload/Main.app/Main", build_macho_bytes())
        # A non-.app sibling entry under Payload/ (e.g. iTunesMetadata.plist-like file).
        zf.writestr("Payload/README.txt", b"not an app bundle")

    metadata = await ipa_analyzer.analyze(buf.getvalue())

    assert metadata["package_identifier"] == "com.acme.main"
    assert metadata.get("main_executable") == "Payload/Main.app/Main"


def test_read_info_plist_returns_empty_dict_for_missing_plist():
    ipa_bytes = build_ipa_bytes(include_info_plist=False)
    with zipfile.ZipFile(__import__("io").BytesIO(ipa_bytes)) as zf:
        result = ipa_analyzer._read_info_plist(zf)
    assert result == {}


def test_find_main_executable_returns_none_with_no_app_dir():
    import io as _io
    buf = _io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/loose_file.txt", b"hi")
    with zipfile.ZipFile(buf) as zf:
        result = ipa_analyzer._find_main_executable(zf, {})
    assert result is None
