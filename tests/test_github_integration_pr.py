"""
Tests for the create_fix_pull_request / get_file_content additions to
siorf.integrations.github.GitHubIntegration - uses a hand-rolled fake
PyGithub Repo (duck-typed) rather than hitting the real GitHub API.
"""
from unittest.mock import MagicMock

import pytest

from siorf.integrations.github import GitHubIntegration


class _FakeContentFile:
    def __init__(self, content: bytes, sha: str = "abc123"):
        self.decoded_content = content
        self.sha = sha


class _FakeCommit:
    def __init__(self, sha: str):
        self.sha = sha


class _FakeBranch:
    def __init__(self, sha: str):
        self.commit = _FakeCommit(sha)


class _FakePullRequest:
    def __init__(self, number: int, html_url: str):
        self.number = number
        self.html_url = html_url


class _FakeRepo:
    def __init__(self, default_branch: str = "main"):
        self.default_branch = default_branch
        self.created_refs = []
        self.updated_files = []
        self.created_prs = []
        self._raise_on_create_ref = False
        self._contents = {}  # path -> _FakeContentFile

    def get_contents(self, path, ref=None):
        content = self._contents.get(path)
        if content is None:
            raise Exception("404 Not Found")
        return content

    def get_branch(self, name):
        return _FakeBranch(sha="base-sha-123")

    def create_git_ref(self, ref, sha):
        if self._raise_on_create_ref:
            raise Exception("Reference already exists")
        self.created_refs.append((ref, sha))

    def update_file(self, path, message, content, sha, branch):
        self.updated_files.append({"path": path, "message": message, "content": content, "sha": sha, "branch": branch})

    def create_pull(self, title, body, head, base):
        pr = _FakePullRequest(number=len(self.created_prs) + 1, html_url=f"https://github.com/acme/app/pull/{len(self.created_prs) + 1}")
        self.created_prs.append({"title": title, "body": body, "head": head, "base": base, "pr": pr})
        return pr


def _integration_with_fake_repo(repo: _FakeRepo) -> GitHubIntegration:
    integration = GitHubIntegration.__new__(GitHubIntegration)
    integration.config = {}
    integration.logger = MagicMock()
    integration.github_token = "tok"
    integration.github_owner = "acme"
    integration.github_repo = "app"
    integration.enabled = True
    integration.github = MagicMock()
    integration.repo = repo
    return integration


@pytest.mark.asyncio
async def test_get_file_content_returns_decoded_text():
    repo = _FakeRepo()
    repo._contents["src/db.py"] = _FakeContentFile(b"def query():\n    pass\n")
    integration = _integration_with_fake_repo(repo)

    content = await integration.get_file_content("src/db.py")

    assert content == "def query():\n    pass\n"


@pytest.mark.asyncio
async def test_get_file_content_returns_none_when_file_missing():
    integration = _integration_with_fake_repo(_FakeRepo())

    content = await integration.get_file_content("does/not/exist.py")

    assert content is None


@pytest.mark.asyncio
async def test_get_file_content_returns_none_when_disabled():
    integration = GitHubIntegration(config={})  # no token/owner/repo -> disabled

    content = await integration.get_file_content("src/db.py")

    assert content is None


@pytest.mark.asyncio
async def test_create_fix_pull_request_creates_branch_commits_and_opens_pr():
    repo = _FakeRepo(default_branch="main")
    repo._contents["src/db.py"] = _FakeContentFile(b"old content", sha="file-sha-1")
    integration = _integration_with_fake_repo(repo)

    result = await integration.create_fix_pull_request(
        file_path="src/db.py",
        fixed_content="new fixed content",
        finding={"vulnerability": "SQL Injection", "severity": "high", "cwe": "CWE-89", "line": 12,
                 "description": "user input concatenated into query"},
        finding_id="finding-42",
        explanation="Switched to parameterized query.",
    )

    assert result is not None
    assert result["pr_number"] == 1
    assert result["branch"] == "siorf-fix/finding-42"
    assert repo.created_refs == [("refs/heads/siorf-fix/finding-42", "base-sha-123")]
    assert repo.updated_files[0]["content"] == "new fixed content"
    assert repo.updated_files[0]["branch"] == "siorf-fix/finding-42"
    assert repo.created_prs[0]["base"] == "main"
    assert repo.created_prs[0]["head"] == "siorf-fix/finding-42"
    assert "AI-generated fix" in repo.created_prs[0]["body"]
    assert "SQL Injection" in repo.created_prs[0]["title"]


@pytest.mark.asyncio
async def test_create_fix_pull_request_reuses_existing_branch_on_retry():
    """A retried request for the same finding_id must not fail just because
    the branch was already created by a prior attempt."""
    repo = _FakeRepo()
    repo._contents["src/db.py"] = _FakeContentFile(b"old content", sha="file-sha-1")
    repo._raise_on_create_ref = True
    integration = _integration_with_fake_repo(repo)

    result = await integration.create_fix_pull_request(
        file_path="src/db.py", fixed_content="new content",
        finding={"vulnerability": "SQLi"}, finding_id="finding-42", explanation="",
    )

    assert result is not None
    assert repo.created_refs == []  # create_git_ref raised, but was tolerated


@pytest.mark.asyncio
async def test_create_fix_pull_request_returns_none_when_disabled():
    integration = GitHubIntegration(config={})

    result = await integration.create_fix_pull_request(
        file_path="x.py", fixed_content="y", finding={}, finding_id="f1",
    )

    assert result is None


@pytest.mark.asyncio
async def test_create_fix_pull_request_returns_none_on_unexpected_error():
    repo = _FakeRepo()
    repo.get_branch = MagicMock(side_effect=Exception("network error"))
    integration = _integration_with_fake_repo(repo)

    result = await integration.create_fix_pull_request(
        file_path="src/db.py", fixed_content="new content",
        finding={"vulnerability": "SQLi"}, finding_id="finding-42",
    )

    assert result is None
