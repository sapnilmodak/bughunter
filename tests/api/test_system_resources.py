"""GET /api/v1/system/resources: admin only, state taken from ResourceManager."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.routers import system
from siorf.controller.resource_manager import ResourceManager
from siorf.core.memory_monitor import MemoryMonitor


def client(role):
    app = FastAPI()
    app.include_router(system.router)
    app.dependency_overrides[get_current_user_dependency] = lambda: {
        "user_id": "u", "role": role, "permissions": [p.value for p in get_permissions_for_role(role)]}
    return TestClient(app)


@pytest.mark.parametrize("role", ["operator", "auditor", "viewer"])
def test_requires_system_admin(role):
    assert client(role).get("/api/v1/system/resources").status_code == 403


def test_admin_gets_real_figures():
    body = client("admin").get("/api/v1/system/resources").json()
    memory = body["memory"]
    assert memory["total_mb"] > 0
    assert memory["used_mb"] + memory["available_mb"] == pytest.approx(memory["total_mb"], abs=0.5)
    assert body["state"] in {"healthy", "warning", "critical", "exhausted"}
    assert body["process"]["memory_mb"] > 0
    assert "active_scans" not in str(body)


def test_state_and_thresholds_come_from_resource_manager(monkeypatch):
    metrics = {"process_memory_mb": 10.0, "process_memory_percent": 1.0, "system_memory_percent": 50.0,
               "system_memory_available_mb": 100.0, "process_cpu_percent": 0.0, "system_cpu_percent": 1.0,
               "active_scans": 0, "active_tasks": 0}
    monkeypatch.setattr(ResourceManager, "_collect_metrics", lambda self: metrics)
    view = MemoryMonitor(config={"memory_warning_threshold": 0.4}).snapshot()
    assert view["state"] == "warning"
    assert view["thresholds"]["memory_warning_percent"] == pytest.approx(40.0)
    assert MemoryMonitor().snapshot()["state"] == "healthy"
