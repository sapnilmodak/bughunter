"""
Tests for siorf.api.routers.remediation.generate_fix_pr - called directly
(bypassing FastAPI's dependency injection, matching this test suite's
convention of testing route functions as plain async functions) with
GitHubIntegration/CodeFixer/RemediationService mocked at the router's
import locations.
"""
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from siorf.api.routers.remediation import GenerateFixPRRequest, generate_fix_pr


def _request(**overrides) -> GenerateFixPRRequest:
    defaults = dict(
        github_owner="acme", github_repo="app", github_token="tok",
        file_path="src/db.py", base_branch=None,
        finding={"vulnerability": "SQLi", "id": "sast-1"}, finding_id=None, scan_id=None,
    )
    defaults.update(overrides)
    return GenerateFixPRRequest(**defaults)


@pytest.mark.asyncio
async def test_denies_when_kill_switch_off():
    service = MagicMock()
    service.create_attempt = AsyncMock()

    with patch.dict(os.environ, {"AUTO_REMEDIATION_PR_ENABLED": "false"}, clear=False):
        with patch("siorf.api.routers.remediation.GitHubIntegration") as mock_github_cls:
            with pytest.raises(HTTPException) as exc_info:
                await generate_fix_pr(_request(), remediation_service=service, current_user={"user_id": "admin"})

    assert exc_info.value.status_code == 403
    mock_github_cls.assert_not_called()
    service.create_attempt.assert_not_called()


@pytest.mark.asyncio
async def test_full_success_flow_persists_attempt():
    service = MagicMock()
    service.create_attempt = AsyncMock(return_value="attempt-123")

    mock_github = MagicMock()
    mock_github.enabled = True
    mock_github.get_file_content = AsyncMock(return_value="vulnerable code")
    mock_github.create_fix_pull_request = AsyncMock(return_value={
        "pr_number": 7, "pr_url": "https://github.com/acme/app/pull/7", "branch": "siorf-fix/sast-1", "finding_id": "sast-1",
    })

    mock_fixer = MagicMock()
    mock_fix_result = MagicMock(fixed_code="fixed code", explanation="explained")
    mock_fixer.generate_fix = AsyncMock(return_value=mock_fix_result)

    with patch.dict(os.environ, {"AUTO_REMEDIATION_PR_ENABLED": "true"}, clear=False):
        with patch("siorf.api.routers.remediation.GitHubIntegration", return_value=mock_github):
            with patch("siorf.api.routers.remediation.CodeFixer", return_value=mock_fixer):
                result = await generate_fix_pr(_request(), remediation_service=service, current_user={"user_id": "admin"})

    assert result["attempt_id"] == "attempt-123"
    assert result["status"] == "succeeded"
    assert result["pr_number"] == 7
    service.create_attempt.assert_called_once()
    assert service.create_attempt.call_args.kwargs["status"] == "succeeded"


@pytest.mark.asyncio
async def test_persists_failed_attempt_when_file_fetch_fails():
    service = MagicMock()
    service.create_attempt = AsyncMock(return_value="attempt-123")

    mock_github = MagicMock()
    mock_github.enabled = True
    mock_github.get_file_content = AsyncMock(return_value=None)

    with patch.dict(os.environ, {"AUTO_REMEDIATION_PR_ENABLED": "true"}, clear=False):
        with patch("siorf.api.routers.remediation.GitHubIntegration", return_value=mock_github):
            with pytest.raises(HTTPException) as exc_info:
                await generate_fix_pr(_request(), remediation_service=service, current_user={"user_id": "admin"})

    assert exc_info.value.status_code == 404
    service.create_attempt.assert_called_once_with(
        finding_id="sast-1", scan_id=None, github_owner="acme", github_repo="app",
        file_path="src/db.py", status="failed",
        error="Could not fetch src/db.py from acme/app", created_by="admin",
    )


@pytest.mark.asyncio
async def test_persists_failed_attempt_when_fix_generation_fails():
    service = MagicMock()
    service.create_attempt = AsyncMock(return_value="attempt-123")

    mock_github = MagicMock()
    mock_github.enabled = True
    mock_github.get_file_content = AsyncMock(return_value="vulnerable code")

    mock_fixer = MagicMock()
    mock_fixer.generate_fix = AsyncMock(return_value=None)

    with patch.dict(os.environ, {"AUTO_REMEDIATION_PR_ENABLED": "true"}, clear=False):
        with patch("siorf.api.routers.remediation.GitHubIntegration", return_value=mock_github):
            with patch("siorf.api.routers.remediation.CodeFixer", return_value=mock_fixer):
                with pytest.raises(HTTPException) as exc_info:
                    await generate_fix_pr(_request(), remediation_service=service, current_user={"user_id": "admin"})

    assert exc_info.value.status_code == 503
    assert service.create_attempt.call_args.kwargs["status"] == "failed"


@pytest.mark.asyncio
async def test_persists_failed_attempt_when_pr_creation_fails():
    service = MagicMock()
    service.create_attempt = AsyncMock(return_value="attempt-123")

    mock_github = MagicMock()
    mock_github.enabled = True
    mock_github.get_file_content = AsyncMock(return_value="vulnerable code")
    mock_github.create_fix_pull_request = AsyncMock(return_value=None)

    mock_fixer = MagicMock()
    mock_fixer.generate_fix = AsyncMock(return_value=MagicMock(fixed_code="fixed", explanation="why"))

    with patch.dict(os.environ, {"AUTO_REMEDIATION_PR_ENABLED": "true"}, clear=False):
        with patch("siorf.api.routers.remediation.GitHubIntegration", return_value=mock_github):
            with patch("siorf.api.routers.remediation.CodeFixer", return_value=mock_fixer):
                with pytest.raises(HTTPException) as exc_info:
                    await generate_fix_pr(_request(), remediation_service=service, current_user={"user_id": "admin"})

    assert exc_info.value.status_code == 502
    assert service.create_attempt.call_args.kwargs["status"] == "failed"


@pytest.mark.asyncio
async def test_rejects_when_github_client_fails_to_initialize():
    service = MagicMock()
    service.create_attempt = AsyncMock()

    mock_github = MagicMock()
    mock_github.enabled = False

    with patch.dict(os.environ, {"AUTO_REMEDIATION_PR_ENABLED": "true"}, clear=False):
        with patch("siorf.api.routers.remediation.GitHubIntegration", return_value=mock_github):
            with pytest.raises(HTTPException) as exc_info:
                await generate_fix_pr(_request(), remediation_service=service, current_user={"user_id": "admin"})

    assert exc_info.value.status_code == 502
