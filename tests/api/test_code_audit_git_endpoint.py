from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.auth.rbac import TenantScope
from siorf.api.routers import code_audit as code_audit_router


@pytest.mark.asyncio
async def test_analyze_git_repository_saves_and_starts_background(monkeypatch):
    service = SimpleNamespace(save_audit=AsyncMock())
    snapshot = SimpleNamespace(
        zip_bytes=b"PK-demo",
        filename="repo-abc123.zip",
        resolved_ref="abc123",
    )

    monkeypatch.setattr(code_audit_router, "_code_audit_config", lambda: {
        "git_enabled": True,
        "git_timeout_seconds": 10.0,
        "git_max_zip_size_bytes": 1024 * 1024,
        "git_allow_local_paths": True,
    })
    monkeypatch.setattr(code_audit_router, "clone_git_source_to_zip", AsyncMock(return_value=snapshot))

    created_tasks = []

    def fake_create_task(coro):
        created_tasks.append(coro)
        coro.close()
        return SimpleNamespace()

    monkeypatch.setattr(code_audit_router.asyncio, "create_task", fake_create_task)

    result = await code_audit_router.analyze_git_repository(
        code_audit_router.GitAuditRequest(repo_url="file:///tmp/repo", ref="main"),
        audit_service=service,
        current_user={"user_id": "u1", "role": "operator"},
        scope=TenantScope("A"),
    )

    assert result["status"] == "running"
    assert result["source"] == "git"
    assert result["resolved_ref"] == "abc123"
    assert service.save_audit.await_count == 1
    assert service.save_audit.await_args.kwargs["tenant_workspace_id"] == "A"
    assert len(created_tasks) == 1


@pytest.mark.asyncio
async def test_analyze_git_repository_respects_disabled_config(monkeypatch):
    monkeypatch.setattr(code_audit_router, "_code_audit_config", lambda: {"git_enabled": False})

    with pytest.raises(HTTPException) as exc_info:
        await code_audit_router.analyze_git_repository(
            code_audit_router.GitAuditRequest(repo_url="https://example.com/repo.git"),
            audit_service=SimpleNamespace(save_audit=AsyncMock()),
            current_user={"user_id": "u1", "role": "operator"},
        )

    assert exc_info.value.status_code == 403

