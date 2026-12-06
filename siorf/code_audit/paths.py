"""
Single source of truth for "is this file production code?".

Before this module existed, engine.py and deep_review.py each carried their
own list, and deep_review's check was `"/tests/" in path` - which never
matches the *relative* paths the tree walker produces (`tests/helpers.py`
has no leading slash), so top-level tests/examples/docs were treated as
production. Every detector and verifier now goes through `path_kind()`.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

PRODUCTION = "production"
TEST = "test"
DOCS = "docs"
EXAMPLE = "example"
TEMPLATE = "template"
VENDOR = "vendor"

_STRICT_TEST_DIRS = {
    "test", "tests", "__tests__", "testing", "testdata", "__mocks__", "mocks", "mock",
    "fixtures", "fixture", "__snapshots__",
}
# Directories that are *often* test material but are product code in some repos (an OpenAPI
# "specs" dir, a "benchmarks" feature with its own API). The project index reclassifies them as
# production when production code imports them - see ProjectIndex._refine_kinds.
AMBIGUOUS_TEST_DIRS = {"spec", "specs", "e2e", "cypress", "stories", "storybook", "benchmarks", "benchmark",
                       "corpus", "corpora"}
_TEST_DIRS = _STRICT_TEST_DIRS | AMBIGUOUS_TEST_DIRS
_DOC_DIRS = {"docs", "doc", "documentation"}
# "sandbox" is intentionally absent: it is a real runtime component in many security tools.
_EXAMPLE_DIRS = {"examples", "example", "demo", "demos", "samples", "sample", "playground", "tutorial"}
_VENDOR_DIRS = {"vendor", "third_party", "third-party", "node_modules", "site-packages"}

_TEST_FILE_RE = re.compile(
    r"(?:^|/)test_[^/]*\.py$"
    r"|(?:^|/)conftest\.py$"
    r"|_test\.(?:go|py|ts|tsx|js|jsx|rb|java|rs|kt|php|cc|cpp|c|cs|swift|scala)$"
    r"|\.(?:test|spec|stories|story|e2e)\.(?:ts|tsx|js|jsx|mjs|cjs)$"
    r"|(?:^|/)(?:jest|vitest|playwright|cypress|karma)\.(?:config|setup)[^/]*$"
    r"|(?:^|/)[^/]*(?:[._-]mock|mock[._-]|[._-]fixture|[._-]stub)[^/]*$",
    re.IGNORECASE,
)
_EXAMPLE_FILE_RE = re.compile(r"(?:^|/)[^/]*(?:dummy|fake|placeholder|example|sample)[^/]*$", re.IGNORECASE)
_TEMPLATE_FILE_RE = re.compile(
    r"\.(?:example|sample|template|dist|tpl)$|(?:^|/)\.env\.(?:example|sample|template|dist)$",
    re.IGNORECASE,
)
_DOC_SUFFIXES = (".md", ".rst", ".txt", ".adoc")


def path_kind(path: str) -> str:
    """Classify a repo-relative path as production / test / docs / example / template / vendor."""
    norm = (path or "").replace("\\", "/").lower()
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    p = PurePosixPath(norm)
    dirs = {part for part in p.parts[:-1]}

    if dirs & _VENDOR_DIRS:
        return VENDOR
    if dirs & _TEST_DIRS or _TEST_FILE_RE.search(norm):
        return TEST
    if _TEMPLATE_FILE_RE.search(norm):
        return TEMPLATE
    if dirs & _DOC_DIRS or norm.endswith(_DOC_SUFFIXES):
        return DOCS
    if dirs & _EXAMPLE_DIRS or _EXAMPLE_FILE_RE.search(norm):
        return EXAMPLE
    return PRODUCTION


def in_test_directory(path: str) -> bool:
    """True when the path sits inside a tests/mocks/fixtures-style directory (not merely named like one)."""
    norm = (path or "").replace("\\", "/").lower().lstrip("/")
    return bool({p for p in PurePosixPath(norm).parts[:-1]} & _TEST_DIRS)


def is_production(path: str) -> bool:
    return path_kind(path) == PRODUCTION
