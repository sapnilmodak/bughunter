"""
IPA Analyzer - thin composition wrapper around the existing
UniversalArtifactParser (siorf/binary_analysis/parsers/universal_parser.py),
which already implements everything an IPA needs:
  - _enrich_ipa: Info.plist (via stdlib plistlib, handles XML and binary
    plist transparently), ATS/NSAllowsArbitraryLoads, URL schemes,
    entitlements, embedded .mobileprovision team identifier.
  - _parse_macho: full Mach-O header/load-command/symbol-table parsing,
    plus string/URL/secret extraction over the binary.

_enrich_ipa alone does not touch the embedded Mach-O executable (it only
reads Info.plist/entitlements/provisioning), so this module additionally
locates Payload/<AppName>.app/<AppName> inside the zip and runs it through
_parse_macho to recover binary-level secrets/strings, mirroring what
APKParser does for classes.dex on the Android side.
"""

import asyncio
import io
import plistlib
import zipfile
from typing import Any, Dict, Optional

from siorf.android_intel.safezip import MAX_ENTRIES
from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.mobile.limits import ScanBudget
from siorf.mobile.parsers import BudgetedArtifactParser
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_MAX_PLIST_BYTES = 16 * 1024 * 1024


def _read_info_plist(
    zip_file: zipfile.ZipFile, budget: Optional[ScanBudget] = None,
) -> Dict[str, Any]:
    """
    Re-read and parse Info.plist directly rather than relying on
    UniversalArtifactParser._enrich_ipa's output - _enrich_ipa only copies
    identifier/version/display_name into artifact.metadata["bundle"], not
    the full plist, so CFBundleExecutable (needed to locate the main
    Mach-O binary) is otherwise unreachable from here.
    """
    plist_name = next((n for n in zip_file.namelist() if n.endswith(".app/Info.plist")), None)
    if not plist_name:
        return {}
    raw = (budget or ScanBudget()).read(zip_file, plist_name, _MAX_PLIST_BYTES)
    if raw is None:
        return {}
    try:
        return plistlib.loads(raw)
    except Exception:  # noqa: BLE001
        return {}


def _find_main_executable(zip_file: zipfile.ZipFile, plist: Dict[str, Any]) -> Optional[str]:
    """Locate the main Mach-O binary inside Payload/<AppName>.app/."""
    names = zip_file.namelist()
    app_dirs = sorted({n.split("/", 2)[1] for n in names if n.startswith("Payload/") and "/" in n[len("Payload/"):]})
    app_dir = next((d for d in app_dirs if d.endswith(".app")), None)
    if not app_dir:
        return None

    executable_name = plist.get("CFBundleExecutable")
    if executable_name:
        candidate = f"Payload/{app_dir}/{executable_name}"
        if candidate in names:
            return candidate

    # Fallback: the file directly inside the .app dir with no extension and
    # no trailing slash is almost always the main executable (Info.plist,
    # *.lproj/, *.storyboardc/, Frameworks/ etc. all have suffixes/subpaths).
    prefix = f"Payload/{app_dir}/"
    direct_children = [
        n for n in names
        if n.startswith(prefix) and "/" not in n[len(prefix):] and not n.endswith("/")
    ]
    no_extension = [n for n in direct_children if "." not in n[len(prefix):]]
    if no_extension:
        return no_extension[0]
    return None


async def analyze(file_bytes: bytes, budget: Optional[ScanBudget] = None) -> Dict[str, Any]:
    """analyze_sync in a thread: parsing is synchronous and CPU bound."""
    return await asyncio.to_thread(analyze_sync, file_bytes, budget)


def analyze_sync(file_bytes: bytes, budget: Optional[ScanBudget] = None) -> Dict[str, Any]:
    """
    Parse an IPA into a metadata dict shaped for siorf.mobile.rules.check_ios:
    bundle info (identifier/version/display_name), ats, url_schemes,
    entitlements, provisioning_files/team_identifier, plus binary-level
    secrets/urls/extracted_strings recovered from the main executable.

    Entries over the budget are not inflated; they are listed in
    metadata["analysis_limits"]. Must not be called on a running event loop.
    """
    budget = budget or ScanBudget()
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zip_file:
            entry_count = len(zip_file.infolist())
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as exc:
        raise BinaryParseError(f"Invalid IPA (not a zip): {exc}") from exc
    if entry_count > MAX_ENTRIES:
        raise BinaryParseError(f"IPA has {entry_count} entries (limit {MAX_ENTRIES})")

    budget.check_deadline()
    parser = BudgetedArtifactParser(budget)
    artifact = asyncio.run(parser.parse(file_bytes, artifact_type="ipa"))
    budget.check_deadline()

    metadata: Dict[str, Any] = dict(artifact.metadata)
    bundle = metadata.get("bundle") or {}
    metadata["package_identifier"] = bundle.get("identifier") or "unknown"
    metadata["version"] = bundle.get("version") or ""
    metadata["capabilities"] = list(artifact.capabilities)
    metadata["indicators"] = list(artifact.indicators)
    # Tagged with source="archive" - this is a whole-zip regex scan, not
    # specific to the Mach-O binary, so it must not be mislabeled as coming
    # from "the binary" once merged with the Mach-O-specific secrets below.
    metadata["secrets"] = [dict(s, source="archive") for s in artifact.secrets]
    metadata["urls"] = list(artifact.urls)

    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zip_file:
            info_plist = _read_info_plist(zip_file, budget)
            executable_path = _find_main_executable(zip_file, info_plist)
            macho_bytes = None
            if executable_path:
                metadata["main_executable"] = executable_path
                macho_bytes = budget.read(zip_file, executable_path)
            if macho_bytes is not None:
                try:
                    macho_artifact = asyncio.run(parser.parse(macho_bytes, artifact_type="macho"))
                    metadata["macho_metadata"] = macho_artifact.metadata
                    metadata["macho_capabilities"] = macho_artifact.capabilities
                    # Binary-level secrets/urls are additive to the archive-level scan.
                    metadata["secrets"] = metadata["secrets"] + [
                        dict(s, source="macho_binary") for s in macho_artifact.secrets
                    ]
                    metadata["urls"] = sorted(set(metadata["urls"]) | set(macho_artifact.urls))
                    metadata["capabilities"] = sorted(set(metadata["capabilities"]) | set(macho_artifact.capabilities))
                except Exception as exc:  # noqa: BLE001
                    # Mach-O parsing of an untrusted, possibly-malformed
                    # executable can fail in ways beyond the explicit
                    # BinaryParseError cases _parse_macho raises directly
                    # (e.g. struct/IndexError from a future change to a
                    # helper that isn't as defensively wrapped) - a failure
                    # here must degrade to "no binary-level findings" rather
                    # than crash the whole IPA scan.
                    logger.debug(f"Main executable Mach-O parse failed: {exc}")
    except zipfile.BadZipFile as exc:
        raise BinaryParseError(f"Invalid IPA (not a zip): {exc}") from exc

    budget.check_deadline()
    metadata["analysis_limits"] = list(budget.skipped)
    return metadata
