"""
SCA Manifest Parsers - extract (name, version, ecosystem) triples from real
dependency manifest files. Every parser only reads what the file actually
declares; nothing is inferred or fabricated. Unresolvable/range-only entries
are still returned (with version=None) since OSV.dev can be queried by
package name alone for advisory awareness, but they're flagged as
"unresolved" in the engine's summary rather than silently dropped.
"""

import json
import re
import xml.etree.ElementTree as ET
from typing import List, Tuple

from siorf.sca.models import ParsedDependency
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Ecosystem identifiers exactly as OSV.dev expects them.
# https://ossf.github.io/osv-schema/#affectedpackage-field
ECOSYSTEM_PYPI = "PyPI"
ECOSYSTEM_NPM = "npm"
ECOSYSTEM_GO = "Go"
ECOSYSTEM_MAVEN = "Maven"
ECOSYSTEM_RUBYGEMS = "RubyGems"

_PY_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<)\s*([A-Za-z0-9.\-+*]+)"
)
_PY_REQ_NAME_ONLY_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*$")

_GOMOD_REQUIRE_LINE_RE = re.compile(r"^\s*([^\s]+)\s+v([0-9][^\s]*)")

_MAVEN_NS = {"m": "http://maven.apache.org/POM/4.0.0"}

_GEMFILE_LOCK_SPEC_RE = re.compile(r"^\s{4}([A-Za-z0-9._-]+)\s+\(([0-9][^)]*)\)")


def parse_requirements_txt(content: str, filename: str) -> List[ParsedDependency]:
    """Parse a pip requirements.txt (PEP 508 subset actually used in the wild)."""
    deps: List[ParsedDependency] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        line = line.split(";")[0].strip()  # drop environment markers
        line = line.split("#")[0].strip()
        if not line:
            continue
        m = _PY_REQ_LINE_RE.match(line)
        if m:
            name, op, version = m.group(1), m.group(2), m.group(3)
            deps.append(ParsedDependency(
                name=name, version=version if op in ("==", "~=") else None,
                ecosystem=ECOSYSTEM_PYPI, manifest_file=filename, direct=True,
            ))
            continue
        m2 = _PY_REQ_NAME_ONLY_RE.match(line)
        if m2:
            deps.append(ParsedDependency(
                name=m2.group(1), version=None,
                ecosystem=ECOSYSTEM_PYPI, manifest_file=filename, direct=True,
            ))
    return deps


def parse_pyproject_toml(content: str, filename: str) -> List[ParsedDependency]:
    """Parse [tool.poetry.dependencies] / PEP 621 [project.dependencies] pins."""
    deps: List[ParsedDependency] = []
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore
        except ImportError:
            logger.warning("No TOML parser available (tomllib/tomli) - skipping %s", filename)
            return deps

    try:
        data = tomllib.loads(content)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to parse pyproject.toml %s: %s", filename, exc)
        return deps

    poetry_deps = (
        data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(data.get("tool", {}).get("poetry", {}), dict) else {}
    )
    for name, spec in poetry_deps.items():
        if name.lower() == "python":
            continue
        version = None
        if isinstance(spec, str):
            version = spec.lstrip("^~=<>! ") or None
        deps.append(ParsedDependency(
            name=name, version=version, ecosystem=ECOSYSTEM_PYPI,
            manifest_file=filename, direct=True,
        ))

    project_deps = data.get("project", {}).get("dependencies", [])
    for entry in project_deps:
        m = _PY_REQ_LINE_RE.match(entry) or None
        if m:
            deps.append(ParsedDependency(
                name=m.group(1), version=m.group(3) if m.group(2) in ("==", "~=") else None,
                ecosystem=ECOSYSTEM_PYPI, manifest_file=filename, direct=True,
            ))
        else:
            name = re.split(r"[<>=!~\[\s]", entry.strip())[0]
            if name:
                deps.append(ParsedDependency(
                    name=name, version=None, ecosystem=ECOSYSTEM_PYPI,
                    manifest_file=filename, direct=True,
                ))
    return deps


def parse_package_json(content: str, filename: str) -> List[ParsedDependency]:
    """Parse npm package.json dependencies/devDependencies (declared ranges)."""
    deps: List[ParsedDependency] = []
    try:
        data = json.loads(content)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to parse package.json %s: %s", filename, exc)
        return deps

    seen_names: set = set()
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, range_spec in (data.get(section) or {}).items():
            if name in seen_names:
                continue  # same package listed in multiple sections (e.g. a peerDependency
                # that's also a devDependency) - query OSV once, not once per section
            seen_names.add(name)
            version = None
            if isinstance(range_spec, str) and re.match(r"^\d", range_spec):
                version = range_spec
            deps.append(ParsedDependency(
                name=name, version=version, ecosystem=ECOSYSTEM_NPM,
                manifest_file=filename, direct=True,
            ))
    return deps


def parse_package_lock_json(content: str, filename: str) -> List[ParsedDependency]:
    """Parse npm package-lock.json (v2/v3 'packages' map) for exact resolved versions."""
    deps: List[ParsedDependency] = []
    try:
        data = json.loads(content)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to parse package-lock.json %s: %s", filename, exc)
        return deps

    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, info in packages.items():
            if not path or not isinstance(info, dict):
                continue
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            version = info.get("version")
            if not name or not version:
                continue
            deps.append(ParsedDependency(
                name=name, version=version, ecosystem=ECOSYSTEM_NPM,
                manifest_file=filename, direct=(path.count("node_modules/") <= 1),
            ))
        return deps

    # v1 lockfile format
    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        def _walk(dep_map: dict, direct: bool) -> None:
            for name, info in dep_map.items():
                if not isinstance(info, dict):
                    continue
                version = info.get("version")
                if version:
                    deps.append(ParsedDependency(
                        name=name, version=version, ecosystem=ECOSYSTEM_NPM,
                        manifest_file=filename, direct=direct,
                    ))
                nested = info.get("dependencies")
                if isinstance(nested, dict):
                    _walk(nested, direct=False)
        _walk(dependencies, direct=True)
    return deps


def parse_go_mod(content: str, filename: str) -> List[ParsedDependency]:
    """Parse go.mod require blocks (single-line and grouped)."""
    deps: List[ParsedDependency] = []
    in_require_block = False
    for raw_line in content.splitlines():
        line = raw_line.split("//")[0].rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block and stripped == ")":
            in_require_block = False
            continue
        if stripped.startswith("require ") and "(" not in stripped:
            stripped = stripped[len("require "):]
            m = _GOMOD_REQUIRE_LINE_RE.match(stripped)
            if m:
                deps.append(ParsedDependency(
                    name=m.group(1), version=m.group(2), ecosystem=ECOSYSTEM_GO,
                    manifest_file=filename, direct=True,
                ))
            continue
        if in_require_block:
            m = _GOMOD_REQUIRE_LINE_RE.match(stripped)
            if m:
                is_indirect = "// indirect" in raw_line
                deps.append(ParsedDependency(
                    name=m.group(1), version=m.group(2), ecosystem=ECOSYSTEM_GO,
                    manifest_file=filename, direct=not is_indirect,
                ))
    return deps


def parse_pom_xml(content: str, filename: str) -> List[ParsedDependency]:
    """Parse Maven pom.xml <dependencies><dependency> entries with explicit versions."""
    deps: List[ParsedDependency] = []
    try:
        root = ET.fromstring(content)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to parse pom.xml %s: %s", filename, exc)
        return deps

    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"

    for dep_el in root.iter(f"{ns}dependency"):
        group_id_el = dep_el.find(f"{ns}groupId")
        artifact_id_el = dep_el.find(f"{ns}artifactId")
        version_el = dep_el.find(f"{ns}version")
        if group_id_el is None or artifact_id_el is None:
            continue
        group_id = (group_id_el.text or "").strip()
        artifact_id = (artifact_id_el.text or "").strip()
        version = (version_el.text or "").strip() if version_el is not None else None
        if version and version.startswith("${"):
            version = None  # property placeholder, not resolvable without full model build
        if not group_id or not artifact_id:
            continue
        deps.append(ParsedDependency(
            name=f"{group_id}:{artifact_id}", version=version, ecosystem=ECOSYSTEM_MAVEN,
            manifest_file=filename, direct=True,
        ))
    return deps


def parse_gemfile_lock(content: str, filename: str) -> List[ParsedDependency]:
    """Parse Ruby Gemfile.lock GEM specs block (exact resolved versions)."""
    deps: List[ParsedDependency] = []
    in_specs = False
    for line in content.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs:
            if line and not line.startswith(" "):
                in_specs = False
                continue
            m = _GEMFILE_LOCK_SPEC_RE.match(line)
            if m:
                deps.append(ParsedDependency(
                    name=m.group(1), version=m.group(2), ecosystem=ECOSYSTEM_RUBYGEMS,
                    manifest_file=filename, direct=True,
                ))
    return deps


# filename (lowercased, basename) -> parser function
_PARSERS = {
    "requirements.txt": parse_requirements_txt,
    "pyproject.toml": parse_pyproject_toml,
    "package.json": parse_package_json,
    "package-lock.json": parse_package_lock_json,
    "go.mod": parse_go_mod,
    "pom.xml": parse_pom_xml,
    "gemfile.lock": parse_gemfile_lock,
}

SUPPORTED_MANIFEST_FILENAMES = sorted(_PARSERS.keys())


def parse_manifest(filename: str, content: str) -> Tuple[List[ParsedDependency], bool]:
    """
    Parse a single manifest file by its basename.

    Returns (dependencies, recognized). If the filename isn't a recognized
    manifest type, recognized=False and dependencies is empty - the caller
    records it under manifests_skipped rather than silently ignoring it.
    """
    basename = filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if basename.startswith("requirements") and basename.endswith(".txt"):
        return parse_requirements_txt(content, filename), True
    parser = _PARSERS.get(basename)
    if not parser:
        return [], False
    try:
        return parser(content, filename), True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Manifest parser error for %s: %s", filename, exc)
        return [], True
