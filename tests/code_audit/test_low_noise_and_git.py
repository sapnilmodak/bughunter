import io
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from siorf.code_audit.engine import CodeAuditEngine
from siorf.code_audit.git_source import GitSourceError, clone_git_source_to_zip


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            archive.writestr(path, content)
    return buf.getvalue()


@pytest.mark.asyncio
async def test_low_noise_triage_confirms_real_secret_and_suppresses_fixture_placeholder():
    # Provider-format GitHub token (shape-valid, randomly generated).
    real_token = "ghp_" + "R7kQ2mZ9vX4tLp8Wn3Ys6Jd1Hc5Fb0GaUe2T"
    zip_bytes = _zip({
        "app/config.py": f"GITHUB_TOKEN = '{real_token}'\n",
        "tests/test_config.py": "API_KEY = 'your-api-key-placeholder'\n",
        "app/feature.py": "# TODO: finish later\n",
    })

    result = await CodeAuditEngine(config={"orphan_detection_enabled": False}).analyze_upload(
        zip_bytes,
        "demo.zip",
    )

    findings = result["findings"]
    real_secret = next(f for f in findings if f["file"] == "app/config.py")

    assert real_secret["review_bucket"] == "confirmed"
    assert real_secret["confidence_score"] >= 80
    assert "evidence:proof" in real_secret["validation_tags"]
    assert real_token not in real_secret["snippet"]

    # A placeholder value is not a secret at all, so it is not reported.
    assert not any(
        f["file"] == "tests/test_config.py" and f["category"] == "possible_hardcoded_secret" for f in findings
    )
    assert all(f["review_bucket"] == "suppressed" for f in findings if f["file"] == "tests/test_config.py")
    # The TODO marker is kept only as a suppressed signal.
    todo = next(f for f in findings if f["rule_id"] == "todo_fixme")
    assert todo["review_bucket"] == "suppressed"
    assert result["review_buckets"]["confirmed"] >= 1
    assert result["review_buckets"]["suppressed"] >= 1


@pytest.mark.asyncio
async def test_git_source_local_repo_can_be_audited_when_enabled(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git executable not available")

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, stdout=subprocess.PIPE)
    subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True)
    (repo / "app.py").write_text("def validate_user(value):\n    return True\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, check=True, stdout=subprocess.PIPE)

    # Some hosts (e.g. Windows with an Application Control policy) block git's
    # upload-pack helper, so even a plain `git clone <local path>` fails. That is a
    # host limitation, not a product defect - skip only when plain git cannot do it.
    probe = subprocess.run(["git", "clone", "-q", str(repo), str(tmp_path / "probe")],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if probe.returncode != 0:
        pytest.skip("host cannot run a plain local `git clone`: " + probe.stderr.decode(errors="ignore")[-120:])

    snapshot = await clone_git_source_to_zip(
        str(repo),
        allow_local_paths=True,
        timeout_seconds=30,
    )
    result = await CodeAuditEngine(config={"orphan_detection_enabled": False}).analyze_upload(
        snapshot.zip_bytes,
        snapshot.filename,
    )

    assert result["files_scanned"] >= 1
    assert any(f["file"] == "app.py" for f in result["findings"])


@pytest.mark.asyncio
async def test_git_source_rejects_local_path_when_disabled(tmp_path):
    with pytest.raises(GitSourceError):
        await clone_git_source_to_zip(str(tmp_path), allow_local_paths=False)

