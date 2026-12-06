"""Routes behind the Analytics, Dashboard customization and UI preference screens.

Runs against SQLite by default. Set DATABASE_TYPE=postgresql and DATABASE_URL to a
throwaway database to run the same persistence checks against PostgreSQL.
"""

import time
import uuid
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import siorf.api.dependencies as api_dependencies
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.api.routers import analytics, charts, dashboard, ui

URL = "http://shop.example:8080/a?x=1"
OWNER = f"user-{uuid.uuid4().hex[:8]}"


class FakeScans:
    """Two scans owned by different users, with the visibility rule the real service applies."""

    def __init__(self):
        now = time.time()
        self.scans = [
            SimpleNamespace(job_id="mine", target="mine.example", created_at=now, owner=OWNER),
            SimpleNamespace(job_id="theirs", target="theirs.example", created_at=now, owner="someone-else"),
        ]
        finding = {"vulnerability": "xss", "endpoint": URL, "confidence": 0.9}
        self.findings = {
            "mine": [{**finding, "severity": "critical"}, {**finding, "severity": "low"}],
            "theirs": [{**finding, "severity": "high"}],
        }

    def _visible(self, scan, user):
        return user is None or user["role"] == "admin" or scan.owner == user["user_id"]

    async def list_scans(self, limit=50, offset=0, requesting_user=None, **_):
        rows = [s for s in self.scans if self._visible(s, requesting_user)]
        return rows[offset:offset + limit], len(rows)

    async def get_findings(self, scan_id, limit=50, offset=0, requesting_user=None, **_):
        if any(s.job_id == scan_id and self._visible(s, requesting_user) for s in self.scans):
            return self.findings[scan_id]
        return []


def _user(role="operator", user_id=OWNER):
    return {
        "user_id": user_id,
        "username": user_id,
        "role": role,
        "permissions": [p.value for p in Permission] if role == "admin" else [
            "scans:create", "scans:read", "scans:update", "findings:read"
        ],
    }


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "ui.db"))
    monkeypatch.setattr(api_dependencies, "_db_instance", None)
    service = FakeScans()
    monkeypatch.setattr(analytics, "scan_service", service)
    monkeypatch.setattr(charts, "scan_service", service)
    monkeypatch.setattr(api_dependencies, "get_scan_service", lambda: service)
    app = FastAPI()
    for module in (analytics, charts, dashboard, ui):
        app.include_router(module.router)
    current = {"user": _user()}
    app.dependency_overrides[get_current_user_dependency] = lambda: current["user"]
    with TestClient(app) as test_client:
        test_client.current = current
        yield test_client


def test_widgets_persist_update_and_delete(client):
    created = client.post("/api/v1/dashboard/widgets", json={
        "widget_type": "stat", "title": "Total", "config": {"metric": "total_scans"},
        "position": {"x": 0, "y": 1, "w": 4, "h": 3},
    })
    assert created.status_code == 200, created.text
    widget_id = created.json()["widget_id"]

    updated = client.put(f"/api/v1/dashboard/widgets/{widget_id}", json={"enabled": False, "position": {"y": 7, "w": 6}})
    assert updated.status_code == 200, updated.text
    [row] = client.get("/api/v1/dashboard/widgets").json()["widgets"]
    assert row["enabled"] is False and row["shared"] is False
    assert row["position"] == {"x": 0, "y": 7, "w": 6, "h": 3}
    assert abs(row["created_at"] - time.time()) < 60  # no float4 truncation

    # Another user neither sees nor deletes it.
    client.current["user"] = _user("admin", "other-admin")
    assert client.get("/api/v1/dashboard/widgets").json()["widgets"] == []
    assert client.delete(f"/api/v1/dashboard/widgets/{widget_id}").status_code == 404

    client.current["user"] = _user("admin", OWNER)
    assert client.delete(f"/api/v1/dashboard/widgets/{widget_id}").status_code == 200
    assert client.delete(f"/api/v1/dashboard/widgets/{widget_id}").status_code == 404


def test_delete_still_requires_permission(client):
    assert client.delete("/api/v1/dashboard/widgets/anything").status_code == 403


def test_layout_round_trip(client):
    layout = {"version": 1, "columns": 12, "sections": [{"id": "kpis", "visible": False}]}
    assert client.put("/api/v1/dashboard/layout", json=layout).status_code == 200
    assert client.put("/api/v1/dashboard/layout", json=layout).status_code == 200  # upsert
    assert client.get("/api/v1/dashboard/layout").json()["layout"] == layout


def test_preferences_saved_flag_and_theme(client):
    first = client.get("/api/v1/ui/preferences").json()
    assert first["saved"] is False
    assert client.put("/api/v1/ui/theme", json="light").status_code == 200
    after_theme = client.get("/api/v1/ui/preferences").json()
    assert after_theme["saved"] is True and after_theme["preferences"] == {"theme": "light"}
    body = {"theme": "dark", "compact_mode": True, "items_per_page": 30}
    assert client.put("/api/v1/ui/preferences", json=body).status_code == 200
    stored = client.get("/api/v1/ui/preferences").json()["preferences"]
    assert stored["compact_mode"] is True and stored["items_per_page"] == 30


def test_storage_failure_is_reported_not_hidden(client, monkeypatch):
    async def broken():
        raise RuntimeError("database down")

    monkeypatch.setattr(dashboard, "get_database", broken)
    monkeypatch.setattr(ui, "get_database", broken)
    for path in ("/api/v1/dashboard/widgets", "/api/v1/dashboard/layout", "/api/v1/ui/preferences"):
        response = client.get(path)
        assert response.status_code == 500, path
        assert "database down" not in response.text


def test_chart_labels_keep_colons(client):
    heat = client.get("/api/v1/charts/heatmap", params={"dimension_x": "endpoint"}).json()["data"]
    assert {cell["x"] for cell in heat} == {URL}
    links = client.get("/api/v1/charts/sankey").json()["links"]
    assert links == [{"source": "xss", "target": URL, "value": 2}]


def test_timeline_and_trends_count_critical(client):
    [row] = client.get("/api/v1/charts/vulnerability-timeline").json()["data"]
    assert row["critical"] == 1 and row["low"] == 1
    [day] = client.get("/api/v1/analytics/trends").json()["trends"]
    assert day["critical_severity"] == 1 and day["low_severity"] == 1


def test_export_json_csv_and_validation(client):
    body = client.get("/api/v1/analytics/export").json()
    assert body["total_scans"] == 1 and body["data"][0]["findings"] == 2
    csv = client.get("/api/v1/analytics/export", params={"format": "csv", "period": "7d"})
    assert csv.status_code == 200 and csv.headers["content-type"].startswith("text/csv")
    header, line = csv.text.strip().split("\n")
    assert header.startswith("date,scans,findings,critical_severity")
    assert line.split(",")[1:4] == ["1", "2", "1"]
    assert client.get("/api/v1/analytics/export", params={"format": "xml"}).status_code == 400


def test_organization_risk_is_scoped_to_the_caller(client):
    mine = client.get("/api/v1/analytics/risk-score").json()
    assert [s["scan_id"] for s in mine["scan_scores"]] == ["mine"]
    client.current["user"] = _user("admin", "boss")
    everyone = client.get("/api/v1/analytics/risk-score").json()
    assert {s["scan_id"] for s in everyone["scan_scores"]} == {"mine", "theirs"}
