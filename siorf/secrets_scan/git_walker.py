"""
Git History Walker - resolves refs, walks commit ancestry, and enumerates
every blob reachable from history (deduplicated by SHA so an unchanged
file across many commits is only scanned once).
"""

from typing import Dict, List, Optional, Set, Tuple

from siorf.secrets_scan.git_objects import (
    GitCommit, GitObjectStore, GitTreeEntry, parse_commit, parse_tree,
)
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


def resolve_head_shas(refs_files: Dict[str, str], head_content: Optional[str]) -> List[str]:
    """
    Resolve starting commit SHAs from .git/HEAD (+ packed-refs / loose refs).

    refs_files: {relative_path_under_.git: text_content}, e.g.
        "refs/heads/main": "<40-hex-sha>\n"
        "packed-refs": "<sha> refs/heads/main\n..."
    head_content: raw text of .git/HEAD, e.g. "ref: refs/heads/main\n" or a bare SHA.
    """
    shas: Set[str] = set()

    def _is_sha(s: str) -> bool:
        s = s.strip()
        return len(s) == 40 and all(c in "0123456789abcdef" for c in s.lower())

    if head_content:
        head_content = head_content.strip()
        if head_content.startswith("ref:"):
            ref_path = head_content[4:].strip()
            if ref_path in refs_files and _is_sha(refs_files[ref_path]):
                shas.add(refs_files[ref_path].strip().lower())
        elif _is_sha(head_content):
            shas.add(head_content.lower())

    for path, content in refs_files.items():
        if path == "packed-refs":
            continue
        if path.startswith("refs/heads/") or path.startswith("refs/tags/"):
            if _is_sha(content):
                shas.add(content.strip().lower())

    packed = refs_files.get("packed-refs", "")
    for line in packed.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("^"):
            continue
        parts = line.split(" ", 1)
        if len(parts) == 2 and _is_sha(parts[0]) and (
            parts[1].startswith("refs/heads/") or parts[1].startswith("refs/tags/")
        ):
            shas.add(parts[0].lower())

    return sorted(shas)


def walk_commits(
    store: GitObjectStore, head_shas: List[str], max_commits: int,
) -> List[GitCommit]:
    """BFS over commit ancestry from every head SHA, deduplicated, capped at max_commits."""
    visited: Set[str] = set()
    commits: List[GitCommit] = []
    queue: List[str] = list(head_shas)

    while queue and len(commits) < max_commits:
        sha = queue.pop(0)
        if sha in visited:
            continue
        visited.add(sha)

        obj = store.get(sha)
        if obj is None or obj.type != "commit":
            continue
        commit = parse_commit(obj)
        if commit is None:
            continue
        commits.append(commit)
        queue.extend(p for p in commit.parent_shas if p not in visited)

    return commits


def enumerate_blobs_for_commit(
    store: GitObjectStore, tree_sha: str, max_entries: int, path_prefix: str = "",
) -> List[Tuple[str, str]]:
    """
    Recursively walk a commit's tree, returning [(path, blob_sha), ...].
    Bounded by max_entries to avoid pathological trees exhausting memory.
    """
    out: List[Tuple[str, str]] = []
    _walk_tree(store, tree_sha, path_prefix, out, max_entries)
    return out


def _walk_tree(
    store: GitObjectStore, tree_sha: str, path_prefix: str,
    out: List[Tuple[str, str]], max_entries: int,
) -> None:
    if len(out) >= max_entries:
        return
    obj = store.get(tree_sha)
    if obj is None or obj.type != "tree":
        return
    entries: List[GitTreeEntry] = parse_tree(obj)
    for entry in entries:
        if len(out) >= max_entries:
            return
        full_path = f"{path_prefix}{entry.name}"
        if entry.is_tree:
            _walk_tree(store, entry.sha, full_path + "/", out, max_entries)
        elif entry.mode in ("100644", "100755", "120000"):
            out.append((full_path, entry.sha))


def collect_unique_blobs(
    store: GitObjectStore, commits: List[GitCommit], max_blobs: int, max_entries_per_tree: int,
) -> Dict[str, List[str]]:
    """
    Returns {blob_sha: [paths it appeared under]}. Each blob is only ever
    resolved/scanned once regardless of how many commits/paths reference it.
    """
    blob_paths: Dict[str, List[str]] = {}
    for commit in commits:
        if len(blob_paths) >= max_blobs:
            break
        for path, blob_sha in enumerate_blobs_for_commit(
            store, commit.tree_sha, max_entries_per_tree
        ):
            if blob_sha not in blob_paths:
                if len(blob_paths) >= max_blobs:
                    break
                blob_paths[blob_sha] = []
            if path not in blob_paths[blob_sha]:
                blob_paths[blob_sha].append(path)
    return blob_paths
