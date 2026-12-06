"""
Deep coverage for siorf/secrets_scan/engine.py: orchestration of working-tree
scanning + git-history scanning over an uploaded repo zip, verifying the
serialized result carries correct file paths, line numbers, source labels,
commit metadata, aggregate counts, and risk scoring - using a REAL
multi-commit git repository (built via subprocess `git`) zipped up exactly
as an upload would arrive.
"""

import io
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from siorf.secrets_scan.engine import SecretsScanEngine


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


def _zip_repo_dir(repo_dir: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for p in repo_dir.rglob("*"):
            if p.is_file():
                archive.write(p, arcname=str(p.relative_to(repo_dir)))
    return buf.getvalue()


def _zip_plain(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            archive.writestr(path, content)
    return buf.getvalue()


requires_git = pytest.mark.skipif(not shutil.which("git"), reason="git executable not available")


# --- working-tree-only scanning (no .git present) ---------------------------

@pytest.mark.asyncio
async def test_working_tree_scan_finds_secret_with_correct_file_and_line():
    zip_bytes = _zip_plain({
        "app/config.py": (
            "DEBUG = True\n"
            'AWS_KEY = "AKI\x41ABCDEFGHIJKLMNOP"\n'
            "PORT = 8080\n"
        ),
        "app/clean.py": "def add(a, b):\n    return a + b\n",
    })

    result = await SecretsScanEngine().analyze_upload(zip_bytes, "demo.zip")

    assert result["files_scanned"] == 2
    assert result["git_history_scanned"] is False
    findings = result["findings"]
    hit = next(f for f in findings if f["file"] == "app/config.py")
    assert hit["rule_id"] == "aws_access_key_id"
    assert hit["line"] == 2
    assert hit["source"] == "working_tree"
    assert hit["commit_sha"] is None
    assert "AKI\x41ABCDEFGHIJKLMNOP" not in hit["redacted_snippet"]

    assert not any(f["file"] == "app/clean.py" for f in findings)
    assert result["counts_by_category"].get("cloud_key") == 1
    assert result["counts_by_source"].get("working_tree") == 1


@pytest.mark.asyncio
async def test_empty_upload_raises_value_error():
    with pytest.raises(ValueError):
        await SecretsScanEngine().analyze_upload(b"", "empty.zip")


@pytest.mark.asyncio
async def test_no_secrets_found_yields_clean_summary_and_full_risk_score():
    zip_bytes = _zip_plain({"app/main.py": "print('nothing to see here')\n"})
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "clean.zip")
    assert result["findings"] == []
    assert result["risk_score"] == 100
    assert result["risk_band"] == "clean"
    assert "no secrets found" in result["summary"]


@pytest.mark.asyncio
async def test_progress_callback_is_invoked_with_expected_stages():
    zip_bytes = _zip_plain({"app/main.py": "print(1)\n"})
    stages = []

    def cb(stage, pct):
        stages.append(stage)

    await SecretsScanEngine().analyze_upload(zip_bytes, "demo.zip", progress_callback=cb)
    assert "validating" in stages
    assert "extracting" in stages
    assert "scanning_working_tree" in stages
    assert "aggregating" in stages
    assert "complete" in stages
    # No .git present -> git-history stages should not be reported
    assert "parsing_git_history" not in stages


@pytest.mark.asyncio
async def test_progress_callback_exceptions_are_swallowed():
    zip_bytes = _zip_plain({"app/main.py": "print(1)\n"})

    def bad_cb(stage, pct):
        raise RuntimeError("boom")

    # Should not raise despite the callback always failing.
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "demo.zip", progress_callback=bad_cb)
    assert result["files_scanned"] == 1


@pytest.mark.asyncio
async def test_binary_file_is_not_regex_scanned_but_extension_check_still_applies():
    zip_bytes = _zip_plain({
        "certs/server.pem": b"\x00\x01\x02BINARYDATA-----BEGIN".decode("latin1"),
    })
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "demo.zip")
    findings = result["findings"]
    # filename-based check still fires even though content is binary/undecoded
    assert any(f["rule_id"] == "suspicious_key_file_extension" for f in findings)


@pytest.mark.asyncio
async def test_findings_are_sorted_by_severity_descending():
    zip_bytes = _zip_plain({
        "a.pem": "-----BEGIN RSA PRIVATE KEY-----\n",  # critical
        "b.env": "REDIS_URL=redis://:pw123@cache:6379/0\n",  # medium
    })
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "demo.zip")
    severities = [f["severity"] for f in result["findings"]]
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    ranks = [order[s] for s in severities]
    assert ranks == sorted(ranks, reverse=True)


@pytest.mark.asyncio
async def test_max_findings_truncates_results():
    files = {f"f{i}.py": f'AWS_KEY = "AKI\x41ABCDEFGHIJKLMN{i:02d}"\n' for i in range(10)}
    zip_bytes = _zip_plain(files)
    engine = SecretsScanEngine(config={"max_findings": 3})
    result = await engine.analyze_upload(zip_bytes, "demo.zip")
    assert result["truncated"] is True
    assert len(result["findings"]) == 3


# --- git-history scanning: the core value prop --------------------------------

@requires_git
@pytest.mark.asyncio
async def test_git_history_scan_finds_secret_removed_from_head(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)

    (repo / "settings.py").write_text(
        'STRIPE_KEY = "sk_live_' + "a" * 20 + '"\n', encoding="utf-8",
    )
    _commit(repo, "accidentally commit stripe key")

    (repo / "settings.py").write_text(
        "STRIPE_KEY = os.environ['STRIPE_KEY']\n", encoding="utf-8",
    )
    _commit(repo, "remove hardcoded stripe key")

    zip_bytes = _zip_repo_dir(repo)
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "repo.zip")

    assert result["git_history_scanned"] is True
    assert result["commits_scanned"] == 2
    assert result["blobs_scanned"] >= 2

    # HEAD's working-tree copy must NOT trigger a finding (secret was removed).
    working_tree_hits = [f for f in result["findings"] if f["source"] == "working_tree"]
    assert not any(f["rule_id"] == "stripe_key" for f in working_tree_hits)

    # But git-history scanning must surface it from the earlier commit's blob.
    history_hits = [f for f in result["findings"] if f["source"] == "git_history"]
    stripe_hit = next(f for f in history_hits if f["rule_id"] == "stripe_key")
    assert stripe_hit["file"] == "settings.py"
    assert stripe_hit["commit_sha"] is not None
    assert len(stripe_hit["commit_sha"]) == 40
    assert stripe_hit["author"] is not None
    assert "Tester" in stripe_hit["author"]
    assert stripe_hit["commit_date"] is not None


@requires_git
@pytest.mark.asyncio
async def test_git_history_scan_reports_correct_line_number_within_historical_blob(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)

    (repo / "old.env").write_text(
        "FOO=bar\nGITHUB_TOKEN=" + "ghp_" + "B" * 36 + "\nBAZ=qux\n", encoding="utf-8",
    )
    _commit(repo, "add env with token")
    (repo / "old.env").unlink()
    _commit(repo, "delete env file entirely")

    zip_bytes = _zip_repo_dir(repo)
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "repo.zip")

    history_hits = [f for f in result["findings"] if f["source"] == "git_history"]
    token_hit = next(f for f in history_hits if f["rule_id"] == "github_token")
    assert token_hit["file"] == "old.env"
    assert token_hit["line"] == 2


@requires_git
@pytest.mark.asyncio
async def test_git_history_disabled_via_config_skips_history_scan(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "s.py").write_text('AWS_KEY = "AKI\x41ABCDEFGHIJKLMNOP"\n', encoding="utf-8")
    _commit(repo, "add secret")
    (repo / "s.py").write_text("clean\n", encoding="utf-8")
    _commit(repo, "remove secret")

    zip_bytes = _zip_repo_dir(repo)
    engine = SecretsScanEngine(config={"include_git_history": False})
    result = await engine.analyze_upload(zip_bytes, "repo.zip")

    assert result["git_history_scanned"] is False
    assert result["commits_scanned"] == 0
    assert not any(f["source"] == "git_history" for f in result["findings"])


@requires_git
@pytest.mark.asyncio
async def test_repo_with_no_commits_reports_git_history_scanned_but_zero_commits(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)  # git init only, no commits -> HEAD ref file doesn't exist yet
    (repo / "readme.txt").write_text("not committed\n", encoding="utf-8")

    zip_bytes = _zip_repo_dir(repo)
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "repo.zip")

    # working tree file is still scanned even with no git commits
    assert result["files_scanned"] == 1
    assert result["commits_scanned"] == 0
    assert result["blobs_scanned"] == 0


@requires_git
@pytest.mark.asyncio
async def test_duplicate_unchanged_blob_across_commits_is_only_scanned_once(tmp_path):
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "constant.py").write_text('SECRET = "sk-ant-' + "z" * 20 + '"\n', encoding="utf-8")
    _commit(repo, "first")
    (repo / "other.py").write_text("x = 1\n", encoding="utf-8")
    _commit(repo, "second, constant.py untouched")

    zip_bytes = _zip_repo_dir(repo)
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "repo.zip")

    history_hits = [
        f for f in result["findings"]
        if f["source"] == "git_history" and f["rule_id"] == "anthropic_key"
    ]
    # constant.py's blob is identical across both commits/trees -> deduped to 1 finding
    assert len(history_hits) == 1


@requires_git
@pytest.mark.asyncio
async def test_risk_score_decreases_and_band_reflects_severity(tmp_path):
    zip_bytes = _zip_plain({
        f"f{i}.pem": "-----BEGIN RSA PRIVATE KEY-----\n" for i in range(3)
    })
    result = await SecretsScanEngine().analyze_upload(zip_bytes, "repo.zip")
    assert result["risk_score"] < 100
    assert result["risk_band"] != "clean"
