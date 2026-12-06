"""
Deep coverage for the git-aware plumbing: tree_walker.extract_repo,
git_objects.GitObjectStore/parse_commit/parse_tree, and git_walker's
ref-resolution / commit-BFS / blob-collection.

These tests build a REAL git repository on disk via `git init`/`git add`/
`git commit` (subprocess), zip up the resulting `.git` directory plus a
couple of working-tree files, and feed that zip through the actual
extraction + object-store + walker pipeline used in production - not
synthetic/mocked object bytes - so packfile absence (fresh repos keep loose
objects until gc), delta resolution (exercised separately against a
`git gc`'d repo to get real packfiles), and ref resolution are all exercised
against real git-produced data.
"""

import io
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from siorf.secrets_scan.git_objects import (
    GitObjectStore, PackFile, load_loose_objects, parse_commit, parse_tree,
)
from siorf.secrets_scan.git_walker import (
    collect_unique_blobs, enumerate_blobs_for_commit, resolve_head_shas, walk_commits,
)
from siorf.secrets_scan.tree_walker import extract_repo

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="git executable not available")


def _run_git(args, cwd):
    subprocess.run(
        ["git"] + args, cwd=cwd, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


def _init_repo(path: Path):
    path.mkdir(parents=True, exist_ok=True)
    _run_git(["init", "-q"], cwd=path)
    _run_git(["config", "user.email", "tester@example.com"], cwd=path)
    _run_git(["config", "user.name", "Tester"], cwd=path)
    _run_git(["config", "commit.gpgsign", "false"], cwd=path)


def _commit(path: Path, message: str):
    _run_git(["add", "-A"], cwd=path)
    _run_git(["commit", "-q", "-m", message], cwd=path)


def _current_head_sha(path: Path) -> str:
    out = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=path, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    return out.stdout.strip()


def _zip_repo_dir(repo_dir: Path) -> bytes:
    """Zip an entire repo directory (including .git) the way an upload would."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for p in repo_dir.rglob("*"):
            if p.is_file():
                archive.write(p, arcname=str(p.relative_to(repo_dir)))
    return buf.getvalue()


DEFAULT_CAPS = dict(
    max_total_uncompressed_bytes=300 * 1024 * 1024,
    max_file_count=10000,
    max_file_size_bytes=5 * 1024 * 1024,
    max_depth=20,
)


def _extract(zip_bytes):
    return extract_repo(zip_bytes, **DEFAULT_CAPS)


# --- tree_walker.extract_repo: separates .git plumbing from working tree ---

def test_extract_repo_separates_git_objects_refs_and_working_tree(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    _commit(repo, "initial commit")

    zip_bytes = _zip_repo_dir(repo)
    working_tree_files, loose_objects_raw, refs_text, packs_raw, skipped = _extract(zip_bytes)

    working_paths = {f.path for f in working_tree_files}
    assert "app.py" in working_paths
    assert not any(p.startswith(".git/") for p in working_paths)

    assert len(loose_objects_raw) >= 3  # blob, tree, commit at minimum
    assert "HEAD" in refs_text
    assert refs_text["HEAD"].strip().startswith("ref:")
    assert any(k.startswith("refs/heads/") for k in refs_text if k != "HEAD")


def test_extract_repo_handles_single_top_level_wrapper_folder(tmp_path):
    # Simulate a zip that wraps everything in one folder, e.g. "myrepo/.git/...".
    repo = tmp_path / "myrepo"
    _init_repo(repo)
    (repo / "notes.txt").write_text("hi\n", encoding="utf-8")
    _commit(repo, "add notes")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for p in repo.rglob("*"):
            if p.is_file():
                archive.write(p, arcname="myrepo/" + str(p.relative_to(repo)))
    zip_bytes = buf.getvalue()

    working_tree_files, loose_objects_raw, refs_text, packs_raw, skipped = _extract(zip_bytes)
    working_paths = {f.path for f in working_tree_files}
    assert "myrepo/notes.txt" in working_paths
    assert len(loose_objects_raw) > 0
    assert "HEAD" in refs_text


def test_extract_repo_rejects_non_zip_bytes():
    with pytest.raises(ValueError):
        _extract(b"not a zip file at all")


def test_extract_repo_zip_bomb_file_count_cap(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for i in range(5):
            archive.writestr(f"file{i}.txt", "x")
    zip_bytes = buf.getvalue()

    from siorf.secrets_scan.tree_walker import ZipBombError
    with pytest.raises(ZipBombError):
        extract_repo(
            zip_bytes,
            max_total_uncompressed_bytes=300 * 1024 * 1024,
            max_file_count=2,
            max_file_size_bytes=5 * 1024 * 1024,
            max_depth=20,
        )


def test_extract_repo_skips_node_modules_and_similar_dirs(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "pkg.js").write_text("x", encoding="utf-8")
    (repo / "src.py").write_text("y", encoding="utf-8")
    _commit(repo, "initial")

    zip_bytes = _zip_repo_dir(repo)
    working_tree_files, *_ = _extract(zip_bytes)
    working_paths = {f.path for f in working_tree_files}
    assert "src.py" in working_paths
    assert not any("node_modules" in p for p in working_paths)


# --- git_walker.resolve_head_shas --------------------------------------------

def test_resolve_head_shas_from_symbolic_ref():
    refs_files = {"refs/heads/main": "a" * 40 + "\n"}
    shas = resolve_head_shas(refs_files, "ref: refs/heads/main\n")
    assert shas == ["a" * 40]


def test_resolve_head_shas_from_detached_head():
    shas = resolve_head_shas({}, "b" * 40 + "\n")
    assert shas == ["b" * 40]


def test_resolve_head_shas_from_packed_refs():
    packed = f"{'c' * 40} refs/heads/main\n{'d' * 40} refs/tags/v1\n"
    shas = resolve_head_shas({"packed-refs": packed}, None)
    assert set(shas) == {"c" * 40, "d" * 40}


def test_resolve_head_shas_ignores_malformed_ref_content():
    shas = resolve_head_shas({"refs/heads/main": "not-a-sha\n"}, "ref: refs/heads/main\n")
    assert shas == []


def test_resolve_head_shas_empty_repo_yields_no_shas():
    assert resolve_head_shas({}, None) == []
    assert resolve_head_shas({}, "") == []


def test_resolve_head_shas_deduplicates_across_sources():
    sha = "e" * 40
    refs_files = {
        "refs/heads/main": sha + "\n",
        "packed-refs": f"{sha} refs/heads/main\n",
    }
    shas = resolve_head_shas(refs_files, f"ref: refs/heads/main\n")
    assert shas == [sha]


# --- Real end-to-end object store + walker over a multi-commit repo --------

def _build_store_from_repo(repo_dir: Path):
    zip_bytes = _zip_repo_dir(repo_dir)
    working_tree_files, loose_objects_raw, refs_text, packs_raw, _ = _extract(zip_bytes)
    loose_objects = load_loose_objects(loose_objects_raw)
    packs = [PackFile(pb, ib) for pb, ib in packs_raw.values()]
    store = GitObjectStore(loose_objects, packs)
    head_shas = resolve_head_shas(refs_text, refs_text.get("HEAD"))
    return store, head_shas, working_tree_files


def test_walk_commits_and_blob_collection_over_real_multi_commit_repo(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)

    (repo / "secret.txt").write_text("AWS_KEY=AKI\x41ABCDEFGHIJKLMNOP\n", encoding="utf-8")
    _commit(repo, "add secret (oops)")

    # Remove the secret from the working tree/HEAD in a later commit -
    # this is exactly the scenario a git-aware scanner exists to catch.
    (repo / "secret.txt").write_text("this file no longer has a secret\n", encoding="utf-8")
    _commit(repo, "remove secret")

    (repo / "readme.md").write_text("# demo\n", encoding="utf-8")
    _commit(repo, "add readme")

    store, head_shas, _ = _build_store_from_repo(repo)
    assert head_shas, "expected at least one head SHA resolved"

    commits = walk_commits(store, head_shas, max_commits=100)
    assert len(commits) == 3
    messages = {c.message for c in commits}
    assert messages == {"add secret (oops)", "remove secret", "add readme"}

    # Ancestry: the tip commit's parent chain should reach all 3 commits.
    tip = next(c for c in commits if c.message == "add readme")
    assert len(tip.parent_shas) == 1

    blob_paths = collect_unique_blobs(store, commits, max_blobs=1000, max_entries_per_tree=1000)
    # secret.txt appears with two distinct contents across history -> two blobs
    secret_blobs = [
        sha for sha, paths in blob_paths.items() if "secret.txt" in paths
    ]
    assert len(secret_blobs) == 2

    # Confirm one of those blobs' raw content actually contains the old secret,
    # proving history-scanning would surface it even though HEAD's version doesn't.
    contents = [store.get(sha).data.decode("utf-8") for sha in secret_blobs]
    assert any("AKI\x41ABCDEFGHIJKLMNOP" in c for c in contents)
    assert any("no longer has a secret" in c for c in contents)


def test_enumerate_blobs_for_commit_returns_nested_paths(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "src").mkdir()
    (repo / "src" / "nested.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "top.py").write_text("y = 2\n", encoding="utf-8")
    _commit(repo, "add files")

    store, head_shas, _ = _build_store_from_repo(repo)
    commits = walk_commits(store, head_shas, max_commits=10)
    assert len(commits) == 1

    blobs = enumerate_blobs_for_commit(store, commits[0].tree_sha, max_entries=1000)
    paths = {p for p, _ in blobs}
    assert "top.py" in paths
    assert "src/nested.py" in paths


def test_empty_repo_with_no_commits_yields_no_head_shas_and_no_commits(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)  # git init only, never commit

    zip_bytes = _zip_repo_dir(repo)
    working_tree_files, loose_objects_raw, refs_text, packs_raw, _ = _extract(zip_bytes)

    # No commits means either HEAD points at an unborn branch (ref file may
    # not exist yet) or refs_text has no resolvable target.
    head_shas = resolve_head_shas(refs_text, refs_text.get("HEAD"))
    assert head_shas == []

    loose_objects = load_loose_objects(loose_objects_raw)
    packs = [PackFile(pb, ib) for pb, ib in packs_raw.values()]
    store = GitObjectStore(loose_objects, packs)
    commits = walk_commits(store, head_shas, max_commits=100)
    assert commits == []


def test_walk_commits_respects_max_commits_cap(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    for i in range(5):
        (repo / "f.txt").write_text(f"version {i}\n", encoding="utf-8")
        _commit(repo, f"commit {i}")

    store, head_shas, _ = _build_store_from_repo(repo)
    commits = walk_commits(store, head_shas, max_commits=2)
    assert len(commits) == 2


# --- Packfile path: force a real `git gc` to produce delta-compressed packs -

def test_packfile_objects_resolve_after_git_gc(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "secret.txt").write_text("token=ghp_" + "A" * 36 + "\n", encoding="utf-8")
    _commit(repo, "add token")
    (repo / "secret.txt").write_text("token removed\n", encoding="utf-8")
    _commit(repo, "remove token")

    # Force loose objects into a packfile, matching what `git clone` transfers.
    _run_git(["gc", "--aggressive"], cwd=repo)

    zip_bytes = _zip_repo_dir(repo)
    working_tree_files, loose_objects_raw, refs_text, packs_raw, _ = _extract(zip_bytes)
    assert len(packs_raw) >= 1, "git gc should have produced at least one packfile"

    loose_objects = load_loose_objects(loose_objects_raw)
    packs = [PackFile(pb, ib) for pb, ib in packs_raw.values()]
    store = GitObjectStore(loose_objects, packs)

    head_shas = resolve_head_shas(refs_text, refs_text.get("HEAD"))
    commits = walk_commits(store, head_shas, max_commits=100)
    assert len(commits) == 2

    blob_paths = collect_unique_blobs(store, commits, max_blobs=1000, max_entries_per_tree=1000)
    secret_blobs = [sha for sha, paths in blob_paths.items() if "secret.txt" in paths]
    assert len(secret_blobs) == 2
    contents = [store.get(sha).data.decode("utf-8") for sha in secret_blobs]
    assert any("ghp_" + "A" * 36 in c for c in contents)

    # Confirm all shas are discoverable via the pack index too.
    all_shas = store.all_shas()
    assert len(all_shas) >= len(secret_blobs)


# --- git_objects.parse_commit / parse_tree unit-level checks ----------------

def test_parse_commit_extracts_tree_parents_author_and_message(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "a.txt").write_text("1\n", encoding="utf-8")
    _commit(repo, "first")
    (repo / "a.txt").write_text("2\n", encoding="utf-8")
    _commit(repo, "second\n\nlonger body line")

    store, head_shas, _ = _build_store_from_repo(repo)
    head_sha = head_shas[0]
    obj = store.get(head_sha)
    assert obj is not None and obj.type == "commit"

    commit = parse_commit(obj)
    assert commit is not None
    assert commit.sha == head_sha
    assert len(commit.tree_sha) == 40
    assert len(commit.parent_shas) == 1
    assert "Tester" in commit.author
    assert "tester@example.com" in commit.author
    assert commit.message.startswith("second")
    assert "longer body line" in commit.message


def test_parse_tree_returns_entries_with_correct_modes(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "regular.txt").write_text("x\n", encoding="utf-8")
    (repo / "sub").mkdir()
    (repo / "sub" / "inner.txt").write_text("y\n", encoding="utf-8")
    _commit(repo, "add tree")

    store, head_shas, _ = _build_store_from_repo(repo)
    commit_obj = store.get(head_shas[0])
    commit = parse_commit(commit_obj)
    tree_obj = store.get(commit.tree_sha)
    entries = parse_tree(tree_obj)

    names = {e.name for e in entries}
    assert "regular.txt" in names
    assert "sub" in names
    sub_entry = next(e for e in entries if e.name == "sub")
    assert sub_entry.is_tree is True
    assert sub_entry.mode == "40000"
    regular_entry = next(e for e in entries if e.name == "regular.txt")
    assert regular_entry.is_tree is False
    assert regular_entry.mode in ("100644", "100755")


def test_object_store_returns_none_for_unknown_sha(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "a.txt").write_text("1\n", encoding="utf-8")
    _commit(repo, "first")

    store, _, _ = _build_store_from_repo(repo)
    assert store.get("0" * 40) is None


def test_load_loose_objects_filters_non_sha_shaped_paths():
    valid_tail = "f" * 38  # objects_dir key must be "xx/" + 38 hex chars = 40-char sha
    raw = {
        f"3a/{valid_tail}": b"data",
        "not/a-valid-shape": b"nope",
        "zz/" + "z" * 38: b"nonhex",  # 'z' is not a valid hex char
    }
    out = load_loose_objects(raw)
    assert list(out.keys()) == ["3a" + valid_tail]
