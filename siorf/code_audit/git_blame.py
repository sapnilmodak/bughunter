"""
Git-Blame-Aware Audit - attributes code-audit findings to the commit/author
that last changed the finding's file, when the uploaded zip contains a
.git directory.

Reuses siorf.secrets_scan's existing pure-stdlib git object/pack parser
(git_objects.py, git_walker.py) directly rather than re-implementing git
parsing - that module already handles loose objects, packfiles, and
OFS_DELTA/REF_DELTA chains safely (see its own docstrings for the security
posture: no real `git` binary, no GitPython, no network access).

This is file-level "who/when last touched this path" attribution, not
true line-level `git blame` (which requires diffing blob content line by
line across history) - stated explicitly as the v1 scope, not silently
implied as something deeper.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from siorf.secrets_scan.git_objects import GitObjectStore, PackFile, load_loose_objects
from siorf.secrets_scan.git_walker import resolve_head_shas, walk_commits, enumerate_blobs_for_commit
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


@dataclass
class CommitAttribution:
    commit_sha: str
    author: str
    author_date: str
    message: str


def build_blame_index(
    loose_objects_raw: Dict[str, bytes],
    refs_text: Dict[str, str],
    packs_raw: Dict[str, tuple],
    *,
    max_commits: int = 500,
    max_tree_entries_per_commit: int = 20000,
) -> Optional[Dict[str, CommitAttribution]]:
    """
    Returns {file_path: CommitAttribution} for the most recent commit (in
    walk order, i.e. HEAD-most first) whose tree contains that path -
    since walk_commits() already returns commits newest-first via BFS from
    HEAD, the first commit encountered for a given path in that order is
    its most recent state, without needing to diff tree content between
    consecutive commits.

    Returns None (not an empty dict) when no .git data was present at all,
    so callers can distinguish "no git history" from "git history present
    but produced no attributable paths".
    """
    has_git = bool(loose_objects_raw) or bool(refs_text) or bool(packs_raw)
    if not has_git:
        return None

    try:
        loose_objects = load_loose_objects(loose_objects_raw)
        packs: List[PackFile] = []
        for name, (pack_bytes, idx_bytes) in packs_raw.items():
            try:
                packs.append(PackFile(pack_bytes, idx_bytes))
            except ValueError as exc:
                logger.warning("code_audit git_blame: failed to parse packfile %s: %s", name, exc)

        store = GitObjectStore(loose_objects, packs)

        head_shas = resolve_head_shas(refs_text, refs_text.get("HEAD"))
        if not head_shas:
            return {}

        commits = walk_commits(store, head_shas, max_commits)
        if not commits:
            return {}

        # walk_commits() returns commits newest-first, but enumerating a
        # commit's full tree gives every path *present at that snapshot*,
        # not just the paths that commit actually changed - a file
        # untouched since commit N still appears in every later commit's
        # tree too. So "first commit (newest-first) where a path appears"
        # is always the newest commit overall, not the commit that last
        # changed it. Attribution requires comparing each path's blob SHA
        # across consecutive commits (oldest-to-newest) and recording the
        # newest commit at which that path's blob SHA actually changed.
        oldest_first = list(reversed(commits))
        blob_sha_by_path: Dict[str, str] = {}
        blame_index: Dict[str, CommitAttribution] = {}

        for commit in oldest_first:
            attribution = CommitAttribution(
                commit_sha=commit.sha,
                author=commit.author,
                author_date=commit.committer_date,
                message=commit.message.splitlines()[0] if commit.message else "",
            )
            for path, blob_sha in enumerate_blobs_for_commit(
                store, commit.tree_sha, max_tree_entries_per_commit
            ):
                if blob_sha_by_path.get(path) != blob_sha:
                    blob_sha_by_path[path] = blob_sha
                    # Walking oldest-to-newest means a later commit's
                    # attribution for the same path correctly overwrites an
                    # earlier one - the last write wins, giving the most
                    # recent commit that actually changed this path's content.
                    blame_index[path] = attribution

        return blame_index
    except Exception as exc:  # noqa: BLE001
        # Malformed/adversarial .git data must degrade to "no blame data",
        # not abort the whole code-honesty audit - the snapshot-only
        # findings are still valid and more important than blame metadata.
        logger.warning("code_audit git_blame: failed to build blame index: %s", exc)
        return {}
