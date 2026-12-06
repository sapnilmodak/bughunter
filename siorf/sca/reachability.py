"""
SCA reachability scoring.

Maps OSV package names onto an :class:`~siorf.sca.import_graph.ImportGraph`
and scores each finding as ``reachable``, ``unknown``, or ``not_imported``.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, Optional, Set

from siorf.sca.import_graph import ImportGraph

# Well-known PyPI distribution name -> import name mismatches.
_PYPI_IMPORT_ALIASES: Dict[str, str] = {
    "pillow": "PIL",
    "pyyaml": "yaml",
    "python-dateutil": "dateutil",
    "beautifulsoup4": "bs4",
    "bs4": "bs4",
    "opencv-python": "cv2",
    "opencv-python-headless": "cv2",
    "scikit-learn": "sklearn",
    "scikit-image": "skimage",
    "protobuf": "google",
    "google-api-python-client": "googleapiclient",
    "attr": "attr",
    "attrs": "attr",
    "pyjwt": "jwt",
    "python-dotenv": "dotenv",
    "typing-extensions": "typing_extensions",
    "msgpack-python": "msgpack",
    "pycrypto": "Crypto",
    "pycryptodome": "Crypto",
    "docker-py": "docker",
}

_STATUS_REACHABLE = "reachable"
_STATUS_NOT_IMPORTED = "not_imported"
_STATUS_UNKNOWN = "unknown"


def package_to_import_candidates(package: str, ecosystem: str) -> Set[str]:
    """
    Derive plausible import/require names for an OSV package.

    Returns a set of candidate module/package identifiers that would appear
    in the import graph if the dependency is used by application code.
    """
    name = (package or "").strip()
    if not name:
        return set()

    eco = (ecosystem or "").strip().lower()
    candidates: Set[str] = set()

    if eco in ("pypi", "python"):
        lower = name.lower()
        candidates.add(name)
        candidates.add(lower)
        candidates.add(lower.replace("-", "_"))
        candidates.add(lower.replace(".", "_"))
        alias = _PYPI_IMPORT_ALIASES.get(lower)
        if alias:
            candidates.add(alias)
            candidates.add(alias.split(".")[0])
        # Top-level only
        candidates.add(lower.replace("-", "_").split(".")[0])
    elif eco in ("npm", "node"):
        candidates.add(name)
        # Scoped packages are stored whole; unscoped use the bare name.
        if name.startswith("@"):
            parts = name.split("/")
            if len(parts) >= 2:
                candidates.add(f"{parts[0]}/{parts[1]}")
        else:
            candidates.add(name.split("/")[0])
    else:
        # Unsupported ecosystem for import matching — leave unknown.
        candidates.add(name)

    return {c for c in candidates if c}


def _normalize_import_set(imports: Iterable[str]) -> Set[str]:
    normalized: Set[str] = set()
    for item in imports:
        if not item:
            continue
        normalized.add(item)
        normalized.add(item.lower())
        # Also index top-level for dotted Python modules already stored.
        if not item.startswith("@"):
            normalized.add(item.split(".")[0])
            normalized.add(item.split(".")[0].lower())
    return normalized


def score_package_reachability(
    package: str,
    ecosystem: str,
    graph: Optional[ImportGraph],
) -> Dict[str, Any]:
    """
    Score a single package against an import graph.

    Returns a dict suitable for attaching onto an SCA finding::

        {
            "supported": bool,
            "status": "reachable" | "unknown" | "not_imported",
            "matched_imports": [...],
            "hint": "...",
        }
    """
    if graph is None or not graph.built:
        return {
            "supported": False,
            "status": _STATUS_UNKNOWN,
            "matched_imports": [],
            "hint": (
                "Manifest-level CVE match; code reachability requires source "
                "files in the upload to build an import graph."
            ),
        }

    eco = (ecosystem or "").strip().lower()
    if eco not in ("pypi", "python", "npm", "node"):
        return {
            "supported": True,
            "status": _STATUS_UNKNOWN,
            "matched_imports": [],
            "hint": (
                f"Import-graph reachability is not mapped for ecosystem "
                f"'{ecosystem}'; treated as unknown."
            ),
        }

    candidates = package_to_import_candidates(package, ecosystem)
    if not candidates:
        return {
            "supported": True,
            "status": _STATUS_UNKNOWN,
            "matched_imports": [],
            "hint": "Could not derive import candidates for this package name.",
        }

    indexed = _normalize_import_set(graph.imports)
    matched = sorted(
        c for c in candidates if c in indexed or c.lower() in indexed
    )

    if matched:
        return {
            "supported": True,
            "status": _STATUS_REACHABLE,
            "matched_imports": matched,
            "hint": (
                f"Package appears imported in application source "
                f"({', '.join(matched[:5])})."
            ),
        }

    return {
        "supported": True,
        "status": _STATUS_NOT_IMPORTED,
        "matched_imports": [],
        "hint": (
            "No matching import/require found in scanned source; the "
            "vulnerable dependency may be unused or only pulled transitively."
        ),
    }


def attach_reachability(
    findings: Iterable[Dict[str, Any]],
    graph: Optional[ImportGraph],
) -> None:
    """Mutate finding dicts in-place, setting a ``reachability`` field on each."""
    for finding in findings:
        finding["reachability"] = score_package_reachability(
            str(finding.get("package") or ""),
            str(finding.get("ecosystem") or ""),
            graph,
        )
