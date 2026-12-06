"""
Shared helpers for building realistic fake IPA zip archives in tests.

An IPA is a zip archive shaped like:
    Payload/<AppName>.app/Info.plist          (binary or XML plist)
    Payload/<AppName>.app/<AppName>           (Mach-O main executable)
    Payload/<AppName>.app/<AppName>.entitlements
    Payload/<AppName>.app/embedded.mobileprovision
    Payload/<AppName>.app/Frameworks/Something.framework/Something

These helpers build minimal-but-real versions of each piece so
siorf.mobile.ipa_analyzer / siorf.binary_analysis.parsers.universal_parser
exercise their real parsing paths (plistlib, zipfile, Mach-O header parsing)
rather than being mocked out.
"""

import io
import plistlib
import struct
import zipfile
from typing import Any, Dict, List, Optional, Tuple


# Mach-O 64-bit little-endian header magic (MH_MAGIC_64), as used on real
# arm64 iOS binaries. UniversalArtifactParser._infer_type / _parse_macho
# special-case this exact magic set.
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 0x2  # filetype: executable


def build_macho_bytes(*, ncmds: int = 0, extra_strings: Optional[List[bytes]] = None) -> bytes:
    """
    Build a minimal-but-structurally-valid 64-bit Mach-O header (no load
    commands by default) followed by some printable ASCII strings so
    _extract_strings/_extract_secrets/_extract_urls have something to find.

    Header layout (mach_header_64, little-endian, 32 bytes):
        magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved
    """
    header = struct.pack(
        "<IiIIIIII",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,  # cpusubtype
        MH_EXECUTE,
        ncmds,
        0,  # sizeofcmds (no load commands actually appended)
        0,  # flags
        0,  # reserved
    )
    tail = b""
    for s in (extra_strings or []):
        tail += s + b"\x00"
    # Pad so the tail is comfortably past the header and contains our strings.
    return header + tail


def build_info_plist(
    *,
    bundle_id: str = "com.example.testapp",
    version: str = "1.2.3",
    display_name: str = "TestApp",
    executable: str = "TestApp",
    ats: Optional[Dict[str, Any]] = None,
    url_schemes: Optional[List[str]] = None,
    binary: bool = False,
) -> bytes:
    plist: Dict[str, Any] = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": version,
        "CFBundleDisplayName": display_name,
        "CFBundleExecutable": executable,
    }
    if ats is not None:
        plist["NSAppTransportSecurity"] = ats
    if url_schemes:
        plist["CFBundleURLTypes"] = [{"CFBundleURLSchemes": url_schemes}]
    fmt = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
    return plistlib.dumps(plist, fmt=fmt)


def build_entitlements_plist(**kv: Any) -> bytes:
    return plistlib.dumps(kv, fmt=plistlib.FMT_XML)


def build_mobileprovision(team_identifier: str = "ABCDE12345") -> bytes:
    # Real .mobileprovision files are CMS/PKCS7-signed plists; the analyzer
    # only regex-scans the raw bytes for the TeamIdentifier <key>/<array>
    # block (see UniversalArtifactParser._enrich_ipa), so a plain XML
    # fragment resembling the plist portion is sufficient and realistic
    # for what a permissive regex scan encounters in the wild.
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>TeamIdentifier</key>
    <array>
        <string>{team_identifier}</string>
    </array>
    <key>AppIDName</key>
    <string>TestApp</string>
</dict>
</plist>
""".encode("utf-8")


def build_ipa_bytes(
    *,
    app_name: str = "TestApp",
    bundle_id: str = "com.example.testapp",
    version: str = "1.2.3",
    ats: Optional[Dict[str, Any]] = None,
    url_schemes: Optional[List[str]] = None,
    entitlements: Optional[Dict[str, Any]] = None,
    include_provisioning: bool = False,
    team_identifier: str = "ABCDE12345",
    include_macho: bool = True,
    macho_extra_strings: Optional[List[bytes]] = None,
    include_info_plist: bool = True,
    extra_files: Optional[Dict[str, bytes]] = None,
    binary_plist: bool = False,
    corrupt_zip: bool = False,
) -> bytes:
    """Build a complete fake .ipa (zip) file as bytes."""
    if corrupt_zip:
        return b"PK\x03\x04this is not a real zip central directory"

    buf = io.BytesIO()
    app_dir = f"Payload/{app_name}.app"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if include_info_plist:
            zf.writestr(
                f"{app_dir}/Info.plist",
                build_info_plist(
                    bundle_id=bundle_id,
                    version=version,
                    executable=app_name,
                    ats=ats,
                    url_schemes=url_schemes,
                    binary=binary_plist,
                ),
            )
        if include_macho:
            zf.writestr(f"{app_dir}/{app_name}", build_macho_bytes(extra_strings=macho_extra_strings))
        if entitlements is not None:
            zf.writestr(f"{app_dir}/{app_name}.entitlements", build_entitlements_plist(**entitlements))
        if include_provisioning:
            zf.writestr(f"{app_dir}/embedded.mobileprovision", build_mobileprovision(team_identifier))
        # A framework directory, to exercise framework_count detection.
        zf.writestr(f"{app_dir}/Frameworks/Dummy.framework/Dummy", b"\x00" * 8)
        if extra_files:
            for name, content in extra_files.items():
                # Stored (uncompressed) so the plaintext survives in the raw
                # zip bytes - UniversalArtifactParser's archive-level
                # secret/URL regex scan (_extract_secrets/_extract_urls) runs
                # over the whole raw file, not per-entry decompressed
                # content, so DEFLATE-compressed entries would hide the
                # very strings these fixtures exist to plant.
                zf.writestr(zipfile.ZipInfo(name), content, zipfile.ZIP_STORED)
    return buf.getvalue()
