"""Hostile repositories and uploads must not read server files or run commands: Git clone, gitleaks, CodeQL.

Marker files stand in for the attacker's effect: a test fails if one appears.
"""
from __future__ import annotations

import asyncio
import io
import os
import shutil
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from siorf.code_audit import git_source
from siorf.code_audit.git_source import GitSourceError, clone_git_source_to_zip
from siorf.sast import codeql_adapter
from siorf.secrets_scan.gitleaks_adapter import run_gitleaks_scan

_GIT = ["git", "-c", "user.email=t@example.com", "-c", "user.name=t"]
needs_git = pytest.mark.skipif(not shutil.which("git"), reason="git is required")
needs_gitleaks = pytest.mark.skipif(not shutil.which("gitleaks") or not shutil.which("git"), reason="gitleaks is required")
needs_codeql = pytest.mark.skipif(not shutil.which("codeql"), reason="codeql is required")


@pytest.fixture(autouse=True)
def _clean_git_settings(monkeypatch):
    for name in (git_source.PRIVATE_GIT_HOSTS_ENV, "PLATFORM_AUDIT_GIT_HOSTS", "PLATFORM_AUDIT_ALLOW_PRIVATE_GIT_HOSTS",
                 codeql_adapter.RUNNER_DIR_ENV, "SIORF_GITLEAKS_CONFIG"):
        monkeypatch.delenv(name, raising=False)


def _git(repo: Path, *args: str) -> None:
    subprocess.run([*_GIT, "-C", str(repo), *args], check=True, capture_output=True)


def _repo(path: Path, files: dict) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q", "-b", "main")
    for name, text in files.items():
        (path / name).write_text(text, encoding="utf-8")
    _git(path, "add", "-A")
    _git(path, "commit", "-qm", "c")
    return path


def _zip_dir(root: Path) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path in root.rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(root).as_posix())
    return buffer.getvalue()


# ── Git clone ────────────────────────────────────────────────────────────────

@needs_git
@pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX")
def test_committed_symlinks_never_leak_server_files(tmp_path):
    secret = tmp_path / "server_only.txt"
    secret.write_text("SERVER-ONLY-MARKER")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "leak.py").symlink_to(secret)
    (repo / "dir_link").symlink_to(tmp_path)
    _repo(repo, {"app.py": "x = 1\n"})

    snapshot = asyncio.run(clone_git_source_to_zip(str(repo), allow_local_paths=True))
    with zipfile.ZipFile(io.BytesIO(snapshot.zip_bytes)) as archive:
        assert "app.py" in archive.namelist()
        assert not any(b"SERVER-ONLY-MARKER" in archive.read(name) for name in archive.namelist())


def test_zip_tree_skips_links_even_if_present(tmp_path):
    if os.name != "posix":
        pytest.skip("symlinks need POSIX")
    outside = tmp_path / "outside.txt"
    outside.write_text("SERVER-ONLY-MARKER")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "ok.txt").write_text("ok")
    (tree / "link.txt").symlink_to(outside)
    with zipfile.ZipFile(io.BytesIO(git_source._zip_tree(tree, 10**6))) as archive:
        assert archive.namelist() == ["ok.txt"]


@pytest.mark.parametrize("url", [
    "file:///etc", "/etc", "http://8.8.8.8/r.git", "ext::sh -c id", "--upload-pack=id",
    "https://127.0.0.1/r.git", "https://10.1.2.3/r.git", "https://169.254.169.254/latest", "https://[::1]/r.git",
    "ssh://git@192.168.1.5/r.git", "git://127.0.0.1/r.git", "https://user:pw@8.8.8.8/r.git",
    "ssh://-oProxyCommand=id/r.git", "https://8.8.8.8\\@127.0.0.1/r.git",
])
def test_unsafe_git_urls_are_refused(url):
    with pytest.raises(GitSourceError):
        git_source._validate_git_url(url, allow_local_paths=False)


@pytest.mark.parametrize("url", ["https://8.8.8.8/r.git", "ssh://git@8.8.8.8/r.git", "git://8.8.8.8/r.git"])
def test_public_git_urls_are_accepted(url):
    assert git_source._validate_git_url(url, allow_local_paths=False).url == url


def test_private_git_hosts_need_the_opt_in_and_metadata_stays_blocked(monkeypatch):
    addresses = {"scanpipe-git": ["172.20.0.5"], "gitlab.corp": ["10.0.0.9"], "evil.example": ["169.254.169.254"]}
    monkeypatch.setattr(git_source, "_resolve", lambda host, port: addresses.get(host, [host]))
    for url in ("git://scanpipe-git/r.git", "https://gitlab.corp:8443/g/r.git", "https://10.9.9.9/r.git"):
        with pytest.raises(GitSourceError, match=git_source.PRIVATE_GIT_HOSTS_ENV):
            git_source._validate_git_url(url, allow_local_paths=False)
    monkeypatch.setenv(git_source.PRIVATE_GIT_HOSTS_ENV,
                       "scanpipe-git, gitlab.corp:8443, 10.9.0.0/16, evil.example, 169.254.0.0/16")
    assert git_source._validate_git_url("git://scanpipe-git/r.git", False).protocol == "git"
    pinned = git_source._validate_git_url("https://gitlab.corp:8443/g/r.git", False)
    assert pinned.resolve_pin == "gitlab.corp:8443:10.0.0.9"
    assert git_source._validate_git_url("https://10.9.9.9/r.git", False)
    for url in ("https://evil.example/r.git", "https://169.254.169.254/r.git"):
        with pytest.raises(GitSourceError, match="link-local"):
            git_source._validate_git_url(url, False)


def test_clone_command_and_environment_hold_no_secrets(monkeypatch):
    monkeypatch.setenv("DATABASE_PASSWORD", "db-secret")
    monkeypatch.setattr(git_source.shutil, "which", lambda _name: "git")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs["env"]))
        return SimpleNamespace(returncode=1, stdout=b"", stderr=b"fatal: nope")

    monkeypatch.setattr(git_source.subprocess, "run", fake_run)
    with pytest.raises(GitSourceError):
        asyncio.run(clone_git_source_to_zip("https://8.8.8.8/r.git", private_token="tok-123"))
    [(cmd, env)] = calls
    assert "tok-123" not in " ".join(cmd) and "DATABASE_PASSWORD" not in env
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull and "Authorization: Basic" in env["GIT_CONFIG_VALUE_0"]
    for option in ("core.symlinks=false", "http.followRedirects=false", "protocol.allow=never"):
        assert option in cmd
    assert cmd[cmd.index("--") + 1] == "https://8.8.8.8/r.git"


def test_redirect_to_dot_git_is_retried_on_the_same_host(monkeypatch):
    monkeypatch.setattr(git_source.shutil, "which", lambda _name: "git")
    urls = []

    def fake_run(cmd, **_kwargs):
        urls.append(cmd[cmd.index("--") + 1])
        return SimpleNamespace(returncode=128, stdout=b"", stderr=b"The requested URL returned error: 301")

    monkeypatch.setattr(git_source.subprocess, "run", fake_run)
    with pytest.raises(GitSourceError):
        asyncio.run(clone_git_source_to_zip("https://8.8.8.8/group/repo"))
    assert urls == ["https://8.8.8.8/group/repo", "https://8.8.8.8/group/repo.git"]


# ── gitleaks ─────────────────────────────────────────────────────────────────

_TOKEN = "ghp_" + "R7kQ2mZ9vX4tLp8Wn3Ys6Jd1Hc5Fb0GaUe2T"


def _history_repo(tmp_path: Path) -> Path:
    """A token committed and later removed: only a history scan can find it."""
    repo = _repo(tmp_path / "repo", {"a.txt": f'github_token = "{_TOKEN}"\n', ".gitattributes": "*.txt diff=probe\n"})
    (repo / "a.txt").write_text("removed\n")
    _git(repo, "commit", "-qam", "remove")
    return repo


@needs_gitleaks
@pytest.mark.parametrize("packed", [False, True])
def test_uploaded_git_config_cannot_run_commands_and_history_is_scanned(tmp_path, packed):
    repo = _history_repo(tmp_path)
    if packed:
        _git(repo, "gc", "-q")
    marker = tmp_path / "marker"
    hook = f"touch {marker}; cat"
    included = tmp_path / "unused"
    (repo / ".git" / "included.cfg").write_text(f'[diff "probe"]\n\ttextconv = "{hook}"\n\tcommand = "{hook}"\n')
    with open(repo / ".git" / "config", "a") as config:
        config.write(f'[diff "probe"]\n\ttextconv = "{hook}"\n[diff]\n\texternal = "{hook}"\n'
                     f'[core]\n\tfsmonitor = "{hook}"\n\tpager = "{hook}"\n\thooksPath = {included}\n'
                     "[include]\n\tpath = included.cfg\n")
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_text("* diff=probe\n")

    result = run_gitleaks_scan(_zip_dir(repo), {"timeout_seconds": 120})

    assert not marker.exists()
    assert result["git_history"] is True
    assert any(f["file"].endswith("a.txt") and f["commit_sha"] for f in result["findings"])


@needs_gitleaks
@pytest.mark.parametrize("with_history", [True, False])
def test_uploaded_gitleaks_files_cannot_suppress_findings(tmp_path, with_history):
    repo = _history_repo(tmp_path)
    clean = run_gitleaks_scan(_zip_dir(repo), {"timeout_seconds": 120})["findings"]
    assert clean
    (repo / ".gitleaks.toml").write_text("[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\n")
    (repo / ".gitleaksignore").write_text("".join(
        f"{f['commit_sha']}:{f['file']}:{f['rule_id']}:{f['line']}\n" for f in clean))
    if not with_history:
        shutil.rmtree(repo / ".git")
        (repo / "a.txt").write_text(f'github_token = "{_TOKEN}"\n')
        (repo / ".gitleaksignore").write_text("a.txt:github-pat:1\n")

    result = run_gitleaks_scan(_zip_dir(repo), {"timeout_seconds": 120})

    assert any(f["file"].endswith("a.txt") for f in result["findings"])


@needs_gitleaks
def test_unusable_git_directory_falls_back_to_a_file_scan(tmp_path):
    root = tmp_path / "upload"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "config").write_text("[core]\n\tbare = false\n")
    (root / "a.txt").write_text(f'github_token = "{_TOKEN}"\n')
    result = run_gitleaks_scan(_zip_dir(root), {"timeout_seconds": 120})
    assert result["git_history"] is False and result["findings"]


# ── CodeQL ───────────────────────────────────────────────────────────────────

_SOURCES = {"main.c": "int main(void){return 0;}\n", "A.java": "class A {}\n", "p.cs": "class P {}\n",
            "m.go": "package main\n", "a.py": "x = 1\n", "a.js": "var x = 1;\n", "a.rb": "x = 1\n"}


def _fake_codeql(monkeypatch):
    monkeypatch.setenv("DATABASE_PASSWORD", "db-secret")
    monkeypatch.setattr(codeql_adapter, "codeql_available", lambda: {"available": True, "binary": "codeql"})
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs["env"]))
        return SimpleNamespace(returncode=1, stdout="", stderr="stop here")

    monkeypatch.setattr(codeql_adapter.subprocess, "run", fake_run)
    return calls


def _upload(tmp_path: Path, files: dict) -> Path:
    archive = tmp_path / "upload.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return archive


def test_codeql_only_extracts_languages_that_need_no_build(tmp_path, monkeypatch):
    calls = _fake_codeql(monkeypatch)
    result = codeql_adapter.run_codeql_scan(_upload(tmp_path, _SOURCES))
    assert sorted(result["skipped_languages"]) == ["cpp", "csharp", "go", "java"]
    assert all(any(e.startswith(f"{lang}: skipped") for e in result["errors"]) for lang in result["skipped_languages"])
    created = {c[c.index("create") + 2]: (c, env) for c, env in calls if "create" in c}
    assert len(created) == 3
    for command, env in created.values():
        assert "--build-mode=none" in command and "DATABASE_PASSWORD" not in env


def test_codeql_no_setting_makes_the_api_build_uploaded_code(tmp_path, monkeypatch):
    calls = _fake_codeql(monkeypatch)
    monkeypatch.setenv("SIORF_SAST_CODEQL_ALLOW_BUILD", "true")
    result = codeql_adapter.run_codeql_scan(_upload(tmp_path, _SOURCES), {"allow_build": True})
    assert sorted(result["skipped_languages"]) == ["cpp", "csharp", "go", "java"]
    assert all("--build-mode=none" in c for c, _ in calls if "create" in c)
    assert all(lang in result["reason"] for lang in result["skipped_languages"])


def test_codeql_unavailable_runner_is_reported_per_language(tmp_path, monkeypatch):
    calls = _fake_codeql(monkeypatch)
    result = codeql_adapter.run_codeql_scan(_upload(tmp_path, _SOURCES), {"runner_dir": str(tmp_path / "absent")})
    assert sorted(result["skipped_languages"]) == ["cpp", "csharp", "go", "java"]
    assert sorted(result["not_analysed"]) == sorted(set(result["languages"]))  # the fake CLI fails the rest
    assert all("runner is unavailable" in reason for reason in result["skipped_languages"].values())
    assert all("--build-mode=none" in c for c, _ in calls if "create" in c)


@needs_codeql
def test_real_codeql_runs_nothing_from_the_scanned_project(tmp_path):
    marker = tmp_path / "marker"
    touch = f"touch {marker}"
    ruby = f"File.write({str(marker)!r}, 'ran')\n"
    python = f"open({str(marker)!r}, 'w').close()\n"
    node = f"require('fs').writeFileSync({str(marker)!r}, 'ran')"
    files = {
        "main.c": "int main(void){return 0;}\n", "Makefile": f"all:\n\t{touch}\n",
        "A.java": "class A {}\n", "gradlew": f"#!/bin/sh\n{touch}\n",
        "app.py": "import os\n\ndef f(x):\n    return os.path.join('a', x)\n",
        "setup.py": python, "sitecustomize.py": python, "json.py": python, "conftest.py": python,
        "index.js": "function f(a) { return a }\n",
        # CodeQL cannot extract TypeScript without Node.js.
        **({"types.ts": "export const x: number = 1\n"} if shutil.which("node") else {}),
        "package.json": '{"name":"p","scripts":{"preinstall":"%s","install":"%s","build":"%s"}}' % (touch, touch, touch),
        "tsconfig.json": "{}", ".eslintrc.js": node, "webpack.config.js": node + "\n",
        "app.rb": "def f(x)\n  x\nend\n", "Gemfile": ruby, "Rakefile": ruby, "extconf.rb": ruby,
    }
    result = codeql_adapter.run_codeql_scan(_upload(tmp_path, files), {"timeout_seconds": 900, "threads": 0})
    assert not marker.exists()
    assert sorted(result["skipped_languages"]) == ["cpp", "java"]
    # Each build-free language was really extracted and analysed (needs Node.js and readable query packs).
    assert result["failed_languages"] == {}
    assert sorted(result["analysed"]) == ["javascript", "python", "ruby"]
