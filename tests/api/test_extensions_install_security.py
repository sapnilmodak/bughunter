"""POST /extensions/install executes plugin code, so it must be admin-only and confined to the plugin directory."""
import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from siorf.api.auth.rbac import Permission
from siorf.api.routers import extensions as ext
from siorf.extensions.plugin_loader import PluginLoader

PLUGIN = "raise SystemExit('must not run')\n"


@pytest.fixture
def loaded(tmp_path, monkeypatch):
    """A real loader whose load_plugin only records what it was asked to execute."""
    loader = PluginLoader(str(tmp_path / "plugins"))
    calls = []
    monkeypatch.setattr(loader, "load_plugin", lambda path: calls.append(path))
    monkeypatch.setattr(ext, "_plugin_manager", SimpleNamespace(loader=loader))
    return loader, calls


def _install(**body):
    with pytest.raises(HTTPException) as err:
        asyncio.run(ext.install_extension(ext.ExtensionInstall(**body), current_user={}))
    return err.value.status_code


@pytest.mark.parametrize("body", [
    {"module_name": "os"},
    {"plugin_path": "ok.py", "module_name": "os"},
    {},
    {"plugin_path": "../outside.py"},
    {"plugin_path": "notes.txt"},
])
def test_rejected_without_loading(loaded, body):
    assert _install(**body) == 400
    assert loaded[1] == []


def test_absolute_path_outside_directory_rejected(loaded, tmp_path):
    outside = tmp_path / "evil.py"
    outside.write_text(PLUGIN)
    assert _install(plugin_path=str(outside)) == 400
    assert loaded[1] == []


def test_file_inside_directory_reaches_loader(loaded):
    loader, calls = loaded
    assert _install(plugin_path="ok.py") == 404  # recording loader returns no plugin
    assert calls == [str(loader.plugin_directory.resolve() / "ok.py")]


def test_requires_system_admin():
    route = next(r for r in ext.router.routes if r.path.endswith("/install"))
    required = [
        cell.cell_contents
        for dep in route.dependant.dependencies
        for cell in (dep.call.__closure__ or ())
    ]
    assert Permission.SYSTEM_ADMIN in required
    assert Permission.SCANS_CREATE not in required
