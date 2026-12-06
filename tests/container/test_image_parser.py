"""
Deep tests for siorf/container/image_parser.py - builds realistic in-memory
`docker save`-style tar exports (outer tar containing manifest.json plus
per-layer tarballs, each layer optionally containing a dpkg status file or
an apk installed db) and verifies package extraction, malformed/incomplete
input handling, and the documented "last layer wins" simplification.
"""

import io
import json
import tarfile

import pytest

from siorf.container.image_parser import parse_image_tar

DPKG_STATUS_CURL = """Package: curl
Status: install ok installed
Priority: optional
Section: web
Installed-Size: 386
Maintainer: Someone <someone@example.com>
Architecture: amd64
Version: 7.88.1-10+deb12u5
Depends: libc6

Package: libssl3
Status: install ok installed
Priority: important
Architecture: amd64
Version: 3.0.11-1~deb12u2

"""

DPKG_STATUS_NOT_INSTALLED = """Package: oldpkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0.0

"""

APK_INSTALLED_SAMPLE = """P:musl
V:1.2.4-r2
A:x86_64

P:busybox
V:1.36.1-r15
A:x86_64

"""


def _make_layer_tar(members: dict) -> bytes:
    """Build a single-layer tarball (as bytes) containing the given
    {path: text_content} members."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for path, content in members.items():
            data = content.encode("utf-8")
            info = tarfile.TarInfo(name=path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_image_tar(manifest, layers: dict) -> bytes:
    """
    Build an outer `docker save`-style tar: manifest.json plus one tar
    member per layer path in `layers` ({layer_path: layer_tar_bytes}).
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        manifest_bytes = json.dumps(manifest).encode("utf-8")
        info = tarfile.TarInfo(name="manifest.json")
        info.size = len(manifest_bytes)
        tar.addfile(info, io.BytesIO(manifest_bytes))

        for layer_path, layer_bytes in layers.items():
            info = tarfile.TarInfo(name=layer_path)
            info.size = len(layer_bytes)
            tar.addfile(info, io.BytesIO(layer_bytes))
    return buf.getvalue()


# --- docker-save (list-form) manifest.json, dpkg-based image --------------------

def test_parses_debian_packages_from_docker_save_manifest():
    layer_bytes = _make_layer_tar({"var/lib/dpkg/status": DPKG_STATUS_CURL})
    manifest = [{
        "Config": "config.json",
        "RepoTags": ["app:1.0"],
        "Layers": ["layer1/layer.tar"],
    }]
    image_tar = _make_image_tar(manifest, {"layer1/layer.tar": layer_bytes})

    packages, layers_parsed = parse_image_tar(image_tar)

    assert layers_parsed == 1
    names = {p.name for p in packages}
    assert names == {"curl", "libssl3"}
    curl = next(p for p in packages if p.name == "curl")
    assert curl.version == "7.88.1-10+deb12u5"
    assert curl.ecosystem == "Debian"
    assert curl.source_layer == "layer1/layer.tar"


def test_dpkg_not_installed_status_is_excluded():
    layer_bytes = _make_layer_tar({"var/lib/dpkg/status": DPKG_STATUS_NOT_INSTALLED})
    manifest = [{"Layers": ["layer1/layer.tar"]}]
    image_tar = _make_image_tar(manifest, {"layer1/layer.tar": layer_bytes})

    packages, _ = parse_image_tar(image_tar)
    assert packages == []


# --- apk-based (Alpine) image -----------------------------------------------------

def test_parses_alpine_packages_from_apk_installed_db():
    layer_bytes = _make_layer_tar({"lib/apk/db/installed": APK_INSTALLED_SAMPLE})
    manifest = [{"Layers": ["layer1/layer.tar"]}]
    image_tar = _make_image_tar(manifest, {"layer1/layer.tar": layer_bytes})

    packages, layers_parsed = parse_image_tar(image_tar)

    assert layers_parsed == 1
    names = {p.name for p in packages}
    assert names == {"musl", "busybox"}
    musl = next(p for p in packages if p.name == "musl")
    assert musl.version == "1.2.4-r2"
    assert musl.ecosystem == "Alpine"


def test_mixed_dpkg_and_apk_present_returns_both():
    """Not realistic for a real image but exercises both parse paths firing
    within the same parse_image_tar call."""
    layer1 = _make_layer_tar({"var/lib/dpkg/status": DPKG_STATUS_CURL})
    layer2 = _make_layer_tar({"lib/apk/db/installed": APK_INSTALLED_SAMPLE})
    manifest = [{"Layers": ["layer1/layer.tar", "layer2/layer.tar"]}]
    image_tar = _make_image_tar(
        manifest, {"layer1/layer.tar": layer1, "layer2/layer.tar": layer2}
    )

    packages, layers_parsed = parse_image_tar(image_tar)
    assert layers_parsed == 2
    ecosystems = {p.ecosystem for p in packages}
    assert ecosystems == {"Debian", "Alpine"}


# --- multi-layer "last layer wins" simplification ---------------------------------

def test_last_layer_with_dpkg_status_wins_over_earlier_layer():
    layer1_bytes = _make_layer_tar({"var/lib/dpkg/status": DPKG_STATUS_CURL})
    later_status = """Package: curl
Status: install ok installed
Version: 7.90.0-1
Architecture: amd64

"""
    layer2_bytes = _make_layer_tar({"var/lib/dpkg/status": later_status})
    manifest = [{"Layers": ["layer1/layer.tar", "layer2/layer.tar"]}]
    image_tar = _make_image_tar(
        manifest, {"layer1/layer.tar": layer1_bytes, "layer2/layer.tar": layer2_bytes}
    )

    packages, layers_parsed = parse_image_tar(image_tar)
    assert layers_parsed == 2
    names = {p.name for p in packages}
    assert names == {"curl"}
    curl = next(p for p in packages if p.name == "curl")
    assert curl.version == "7.90.0-1"
    assert curl.source_layer == "layer2/layer.tar"


# --- OCI-index-style manifest.json (dict with "layers" of blob digests) -----------

def test_parses_oci_style_manifest_with_blob_digest_layers():
    layer_bytes = _make_layer_tar({"var/lib/dpkg/status": DPKG_STATUS_CURL})
    digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85"
    manifest = {
        "schemaVersion": 2,
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{digest}"}],
    }
    image_tar = _make_image_tar(manifest, {f"blobs/sha256/{digest}": layer_bytes})

    packages, layers_parsed = parse_image_tar(image_tar)
    assert layers_parsed == 1
    assert {p.name for p in packages} == {"curl", "libssl3"}


# --- malformed / incomplete input handling -----------------------------------------

def test_no_manifest_json_raises_value_error():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        data = b"not a manifest"
        info = tarfile.TarInfo(name="something_else.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    with pytest.raises(ValueError, match="No manifest.json"):
        parse_image_tar(buf.getvalue())


def test_manifest_lists_no_layers_raises_value_error():
    manifest = [{"Layers": []}]
    image_tar = _make_image_tar(manifest, {})
    with pytest.raises(ValueError, match="no layers"):
        parse_image_tar(image_tar)


def test_unrecognized_manifest_shape_raises_value_error():
    manifest = {"foo": "bar"}
    image_tar = _make_image_tar(manifest, {})
    with pytest.raises(ValueError, match="Unrecognized manifest"):
        parse_image_tar(image_tar)


def test_layer_listed_in_manifest_but_missing_from_tar_is_skipped_not_fatal():
    manifest = [{"Layers": ["ghost/layer.tar"]}]
    image_tar = _make_image_tar(manifest, {})  # layer never actually written

    packages, layers_parsed = parse_image_tar(image_tar)
    assert packages == []
    assert layers_parsed == 0


def test_layer_exceeding_max_layer_bytes_is_skipped():
    layer_bytes = _make_layer_tar({"var/lib/dpkg/status": DPKG_STATUS_CURL})
    manifest = [{"Layers": ["layer1/layer.tar"]}]
    image_tar = _make_image_tar(manifest, {"layer1/layer.tar": layer_bytes})

    packages, layers_parsed = parse_image_tar(image_tar, max_layer_bytes=10)
    assert layers_parsed == 0
    assert packages == []


def test_layer_with_no_package_db_produces_no_packages_but_still_counts_as_parsed():
    layer_bytes = _make_layer_tar({"some/other/file.txt": "hello"})
    manifest = [{"Layers": ["layer1/layer.tar"]}]
    image_tar = _make_image_tar(manifest, {"layer1/layer.tar": layer_bytes})

    packages, layers_parsed = parse_image_tar(image_tar)
    assert layers_parsed == 1
    assert packages == []


def test_completely_invalid_tar_bytes_raise_value_error():
    with pytest.raises(ValueError, match="Invalid image tar"):
        parse_image_tar(b"this is definitely not a tar file")


def test_dpkg_status_leading_dot_slash_member_path_is_still_found():
    """Some `docker save` exports store layer contents with a leading './'
    on member paths - the fallback getmember('./' + path) lookup must work."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        data = DPKG_STATUS_CURL.encode("utf-8")
        info = tarfile.TarInfo(name="./var/lib/dpkg/status")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    layer_bytes = buf.getvalue()

    manifest = [{"Layers": ["layer1/layer.tar"]}]
    image_tar = _make_image_tar(manifest, {"layer1/layer.tar": layer_bytes})

    packages, _ = parse_image_tar(image_tar)
    assert {p.name for p in packages} == {"curl", "libssl3"}
