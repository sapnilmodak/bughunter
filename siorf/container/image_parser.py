"""
Image Parser - extracts installed OS packages from a Docker/OCI image tar
export (produced by `docker save image:tag -o image.tar`), without needing
a running Docker daemon. Pure stdlib tarfile/gzip/json parsing.

Layers are read in the order listed in manifest.json and the LAST layer
that contains a given package-database path wins - a documented
simplification versus a full whiteout-aware filesystem union, since a
package database file is normally only ever present/modified in full by
whichever layer's package manager last touched it.
"""

import json
import re
import tarfile
from io import BytesIO
from typing import Dict, List, Optional, Tuple

from siorf.container.models import ImagePackage
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_DPKG_STATUS_PATH = "var/lib/dpkg/status"
_APK_INSTALLED_PATH = "lib/apk/db/installed"

_DPKG_STANZA_SEP = "\n\n"
_OS_RELEASE_PATHS = ("usr/lib/os-release", "etc/os-release")


def _dpkg_ecosystem(os_release: Optional[str], status_content: str) -> str:
    """OSV ecosystem for a dpkg-based image: Ubuntu releases are not Debian."""
    fields = {
        key: value.strip().strip("\"'")
        for key, _, value in (line.partition("=") for line in (os_release or "").splitlines())
    }
    distro = fields.get("ID", "").lower()
    if distro == "ubuntu":
        release = fields.get("VERSION_ID", "")
        if not release:
            return "Ubuntu"
        year, _, month = release.partition(".")
        lts = month == "04" and year.isdigit() and int(year) % 2 == 0
        return f"Ubuntu:{release}:LTS" if lts else f"Ubuntu:{release}"
    if not distro and re.search(r"^Version:.*ubuntu", status_content, re.MULTILINE) and re.search(
        r"^Maintainer:.*ubuntu", status_content, re.MULTILINE | re.IGNORECASE
    ):
        return "Ubuntu"
    return "Debian"


def _parse_dpkg_status(
    content: str, layer_name: str, ecosystem: str = "Debian"
) -> List[ImagePackage]:
    """Parse a Debian/Ubuntu var/lib/dpkg/status file (RFC822-ish stanzas)."""
    packages: List[ImagePackage] = []
    for stanza in content.split(_DPKG_STANZA_SEP):
        if not stanza.strip():
            continue
        fields: Dict[str, str] = {}
        current_key: Optional[str] = None
        for line in stanza.splitlines():
            if line.startswith(" ") and current_key:
                continue  # continuation line, not needed for name/version
            m = re.match(r"^([A-Za-z-]+):\s*(.*)$", line)
            if m:
                current_key = m.group(1)
                fields[current_key] = m.group(2).strip()
        name = fields.get("Package")
        version = fields.get("Version")
        status = fields.get("Status", "")
        if name and version and "installed" in status:
            # Debian/Ubuntu advisories are keyed by source package:
            # "Source: glibc" or "Source: glibc (2.35-0ubuntu3)".
            source = re.match(r"^(\S+)(?:\s+\((\S+)\))?", fields.get("Source", ""))
            packages.append(ImagePackage(
                name=name, version=version, ecosystem=ecosystem, source_layer=layer_name,
                source_name=source.group(1) if source else None,
                source_version=source.group(2) if source else None,
            ))
    return packages


def _parse_apk_installed(content: str, layer_name: str) -> List[ImagePackage]:
    """Parse an Alpine lib/apk/db/installed file (key:value stanza format)."""
    packages: List[ImagePackage] = []
    name: Optional[str] = None
    version: Optional[str] = None
    for line in content.splitlines():
        if not line.strip():
            if name and version:
                packages.append(ImagePackage(
                    name=name, version=version, ecosystem="Alpine", source_layer=layer_name,
                ))
            name, version = None, None
            continue
        if line.startswith("P:"):
            name = line[2:].strip()
        elif line.startswith("V:"):
            version = line[2:].strip()
    if name and version:
        packages.append(ImagePackage(
            name=name, version=version, ecosystem="Alpine", source_layer=layer_name,
        ))
    return packages


_MAX_PACKAGE_DB_MEMBER_BYTES = 50 * 1024 * 1024  # dpkg/apk status files are never legitimately larger


def _read_layer_tar_member(layer_bytes: bytes, member_path: str) -> Optional[str]:
    """
    Read one member's text content out of a (possibly gzipped) layer tarball.

    The outer layer's stored byte size is capped by the caller (max_layer_bytes),
    but that only bounds the compressed/stored bytes of the layer itself - it
    does not bound the decompressed size of an individual member once this
    function opens the layer as its own tarfile. A layer can be a highly
    compressed gzip stream whose declared member size decompresses to many
    times the outer cap, so the member's declared size is checked here too,
    independently, before any read() call is issued.
    """
    try:
        with tarfile.open(fileobj=BytesIO(layer_bytes)) as layer_tar:
            try:
                member = layer_tar.getmember(member_path)
            except KeyError:
                try:
                    member = layer_tar.getmember("./" + member_path)
                except KeyError:
                    return None
            if member.size > _MAX_PACKAGE_DB_MEMBER_BYTES:
                logger.warning(
                    "Layer member %s declares %s bytes, exceeding the %s byte "
                    "package-database size limit - skipping",
                    member_path, member.size, _MAX_PACKAGE_DB_MEMBER_BYTES,
                )
                return None
            extracted = layer_tar.extractfile(member)
            if extracted is None:
                return None
            return extracted.read(_MAX_PACKAGE_DB_MEMBER_BYTES + 1).decode(
                "utf-8", errors="replace"
            )
    except (tarfile.TarError, KeyError) as exc:
        logger.debug("Failed to read layer tar member %s: %s", member_path, exc)
        return None


def parse_image_tar(
    image_tar_bytes: bytes,
    max_layer_bytes: int = 500 * 1024 * 1024,
) -> Tuple[List[ImagePackage], int]:
    """
    Parse a `docker save`-style OCI/Docker image tar export.

    Returns (packages, layers_parsed). Raises ValueError for a structurally
    invalid image tar (no manifest.json, no layer entries).
    """
    try:
        with tarfile.open(fileobj=BytesIO(image_tar_bytes)) as outer_tar:
            names = outer_tar.getnames()
            manifest_name = next((n for n in names if n.endswith("manifest.json")), None)
            if not manifest_name:
                raise ValueError(
                    "No manifest.json found in image tar - expected a `docker save` export"
                )
            manifest_member = outer_tar.extractfile(manifest_name)
            if manifest_member is None:
                raise ValueError("manifest.json is present but unreadable")
            manifest = json.loads(manifest_member.read().decode("utf-8", errors="replace"))

            if isinstance(manifest, list):
                layer_paths: List[str] = []
                for entry in manifest:
                    layer_paths.extend(entry.get("Layers", []) or [])
            elif isinstance(manifest, dict) and "layers" in manifest:
                # OCI index.json / config-manifest style: layers are blob digests,
                # not tar member paths directly - resolve via the blobs directory.
                layer_paths = [
                    f"blobs/sha256/{layer['digest'].split(':', 1)[1]}"
                    for layer in manifest.get("layers", [])
                    if layer.get("digest", "").startswith("sha256:")
                ]
            else:
                raise ValueError("Unrecognized manifest.json shape")

            if not layer_paths:
                raise ValueError("manifest.json lists no layers")

            dpkg_content: Optional[Tuple[str, str]] = None  # (content, layer_name)
            apk_content: Optional[Tuple[str, str]] = None
            layers_parsed = 0
            os_release: Optional[str] = None

            for layer_path in layer_paths:
                try:
                    layer_member = outer_tar.getmember(layer_path)
                except KeyError:
                    try:
                        layer_member = outer_tar.getmember("./" + layer_path)
                    except KeyError:
                        logger.warning(
                            "Layer %s listed in manifest but not found in tar", layer_path
                        )
                        continue
                if layer_member.size > max_layer_bytes:
                    logger.warning(
                        "Layer %s exceeds max_layer_bytes (%s > %s), skipping",
                        layer_path, layer_member.size, max_layer_bytes,
                    )
                    continue
                layer_file = outer_tar.extractfile(layer_member)
                if layer_file is None:
                    continue
                layer_bytes = layer_file.read()
                layers_parsed += 1

                for os_path in _OS_RELEASE_PATHS:
                    os_text = _read_layer_tar_member(layer_bytes, os_path)
                    if os_text:
                        os_release = os_text
                        break

                dpkg_text = _read_layer_tar_member(layer_bytes, _DPKG_STATUS_PATH)
                if dpkg_text:
                    dpkg_content = (dpkg_text, layer_path)

                apk_text = _read_layer_tar_member(layer_bytes, _APK_INSTALLED_PATH)
                if apk_text:
                    apk_content = (apk_text, layer_path)

            packages: List[ImagePackage] = []
            if dpkg_content:
                packages.extend(_parse_dpkg_status(
                    dpkg_content[0], dpkg_content[1],
                    _dpkg_ecosystem(os_release, dpkg_content[0]),
                ))
            if apk_content:
                packages.extend(_parse_apk_installed(apk_content[0], apk_content[1]))

            return packages, layers_parsed
    except tarfile.TarError as exc:
        raise ValueError(f"Invalid image tar: {exc}") from exc
