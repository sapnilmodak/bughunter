"""Actions on a connected device: administrators only, a named non-local device,
validated input, and an audit record."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from siorf.android_exploiter import intent_runner
from siorf.api import dependencies as api_dependencies
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission, Role, get_permissions_for_role
from siorf.api.routers import mobile, workbench
from siorf.api.services.mobile_service import get_mobile_service
from siorf.mobile import dynamic_frida

ROUTES = [
    ("get", "/api/v1/mobile/dynamic/devices", None),
    ("post", "/api/v1/mobile/dynamic/attach", {"target": "com.example.app", "device_id": "usb1"}),
    ("post", "/api/v1/workbench/android/intent", {"package": "com.example.app", "activity": ".Main"}),
    ("post", "/api/v1/workbench/android/deeplink", {"uri": "app://x"}),
]


class FakeSession:
    pid = 42

    def detach(self):
        pass


class FakeDevice:
    def __init__(self, device_id, kind):
        self.id, self.name, self.type = device_id, device_id, kind
        self.calls = []

    def attach(self, target):
        self.calls.append(("attach", target))
        return FakeSession()

    def spawn(self, argv):
        self.calls.append(("spawn", argv))
        return 42

    def resume(self, pid):
        self.calls.append(("resume", pid))


@pytest.fixture
def devices(monkeypatch):
    known = {"usb1": FakeDevice("usb1", "usb"), "local": FakeDevice("local", "local")}
    local_calls = []

    def get_local_device():
        local_calls.append(1)
        return known["local"]

    frida = SimpleNamespace(get_device=known.__getitem__, get_local_device=get_local_device,
                            enumerate_devices=lambda: list(known.values()))
    monkeypatch.setenv(dynamic_frida.ENV_FLAG, "true")
    monkeypatch.setattr(dynamic_frida, "_import_frida", lambda: frida)
    return SimpleNamespace(known=known, local_calls=local_calls)


@pytest.fixture
def api(monkeypatch, devices):
    audits = []

    class Db:
        async def add_audit(self, actor, action, detail):
            json.dumps(detail)
            audits.append((actor, action, detail))

    db = Db()

    async def database():
        return db

    async def mobile_service():
        return SimpleNamespace(db=db)

    async def fake_run_shell(args, timeout=30.0):
        return {"ok": True}

    monkeypatch.setattr(api_dependencies, "get_database", database)
    monkeypatch.setattr(intent_runner, "run_shell", fake_run_shell)
    app = FastAPI()
    app.include_router(mobile.router)
    app.include_router(workbench.router)
    app.dependency_overrides[get_mobile_service] = mobile_service

    def client(role):
        app.dependency_overrides[get_current_user_dependency] = lambda: {
            "user_id": f"u-{role}", "role": role,
            "permissions": [p.value for p in get_permissions_for_role(role)]}
        return TestClient(app)

    return SimpleNamespace(client=client, audits=audits)


def test_only_administrators_hold_the_device_permission():
    permission = Permission.MOBILE_DEVICE_TEST
    holders = [role for role in Role if permission in get_permissions_for_role(role.value)]
    assert holders == [Role.ADMIN]


@pytest.mark.parametrize("method, path, body", ROUTES)
@pytest.mark.parametrize("role", ["operator", "auditor", "viewer"])
def test_non_administrators_are_refused(api, devices, role, method, path, body):
    response = api.client(role).request(method, path, json=body)
    assert response.status_code == 403
    assert not devices.known["usb1"].calls and not api.audits


@pytest.mark.parametrize("method, path, body", ROUTES)
def test_administrator_actions_are_audited(api, method, path, body):
    response = api.client("admin").request(method, path, json=body)
    assert response.status_code == 200, response.text
    [(actor, action, detail)] = api.audits
    assert actor == "u-admin" and action.startswith("mobile.") and detail["success"] is True
    for value in (body or {}).values():
        assert value in detail.values()


def test_attach_api_requires_a_device(api, devices):
    response = api.client("admin").post("/api/v1/mobile/dynamic/attach", json={"target": "com.example.app"})
    assert response.status_code == 422
    assert not devices.local_calls


def test_attach_never_falls_back_to_the_local_device(devices):
    result = dynamic_frida.attach("com.example.app")
    assert result["success"] is False and not devices.local_calls
    assert not devices.known["local"].calls


@pytest.mark.parametrize("spawn", [True, False])
def test_local_type_devices_are_refused(devices, spawn):
    result = dynamic_frida.attach("com.example.app", device_id="local", spawn=spawn)
    assert result["success"] is False and result["attached"] is False
    assert "local" in result["message"].lower()
    assert not devices.known["local"].calls


@pytest.mark.parametrize("target", ["/bin/sh", "sh", "com.a;id", "com.example.app\n", "-x.y"])
def test_spawn_needs_a_package_name(devices, target):
    result = dynamic_frida.attach(target, device_id="usb1", spawn=True)
    assert result["success"] is False
    assert not devices.known["usb1"].calls


@pytest.mark.parametrize("target", ["com.example.app", "com.example.my-app"])
def test_spawn_on_a_usb_device(devices, target):
    assert dynamic_frida.attach(target, device_id="usb1", spawn=True)["success"]
    assert devices.known["usb1"].calls[0] == ("spawn", [target])


# ---------------------------------------------------------------- adb

@pytest.fixture
def sent(monkeypatch):
    calls = []

    async def fake_run_shell(args, timeout=30.0):
        calls.append(args)
        return {"ok": True}

    monkeypatch.setattr(intent_runner, "run_shell", fake_run_shell)
    return calls


@pytest.mark.parametrize("extras", [
    ["-n", "com.other/.Secret"], ["--es", "k", "v", "-n", "com.other/.Secret"],
    ["-a", "android.intent.action.DELETE"], ["--user", "0"], ["-d", "app://x"], ["com.other/.Secret"],
    ["--es", "k"], ["--esn"], ["--ez", "k"], ["--es", "", "v"], ["--es=k", "v"],
])
def test_extras_cannot_add_other_am_arguments(sent, extras):
    result = asyncio.run(intent_runner.start_exported_activity("com.example.app", ".Main", extras))
    assert not result["ok"] and not sent


def test_every_typed_extra_is_accepted(sent):
    extras = ["--es", "a", "-n", "--ez", "b", "true", "--ei", "c", "-5", "--el", "d", "9",
              "--ef", "e", "1.5", "--eu", "f", "app://x", "--esn", "g"]
    assert asyncio.run(intent_runner.start_exported_activity("com.example.app", ".Main", extras))["ok"]
    assert len(sent[0]) == 1 + 4 + len(extras)


def test_missing_adb_is_an_error_result(monkeypatch, tmp_path):
    monkeypatch.setenv("SIORF_ADB_ENABLED", "1")
    monkeypatch.setenv("ADB_PATH", str(tmp_path / "no-adb"))
    result = asyncio.run(intent_runner.run_shell(["devices"]))
    assert result["ok"] is False and "adb" in result["error"].lower()


def test_a_timed_out_adb_process_is_killed_and_reaped(monkeypatch):
    events = []

    class Hung:
        returncode = None

        async def communicate(self):
            await asyncio.sleep(60)

        def kill(self):
            events.append("kill")

        async def wait(self):
            events.append("wait")

    async def spawn(*args, **kwargs):
        return Hung()

    monkeypatch.setenv("SIORF_ADB_ENABLED", "1")
    monkeypatch.setattr(intent_runner.asyncio, "create_subprocess_exec", spawn)
    result = asyncio.run(intent_runner.run_shell(["devices"], timeout=0.05))
    assert result["error"] == "adb timeout" and events == ["kill", "wait"]
