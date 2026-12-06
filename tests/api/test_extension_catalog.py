"""Local extension catalog: browsing never executes code; dependencies terminate; SHA-256 allowlist."""
import hashlib
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.routers import extension_catalog, extensions
from siorf.extensions.marketplace import ExtensionMarketplace, satisfies, version_key
from siorf.extensions.plugin_loader import PluginLoader
from siorf.extensions.plugin_manager import PluginManager


def plugin(name, version="1.0.0", deps=(), marker=None):
    side_effect = f"open({str(marker)!r}, 'w').write('ran')\n" if marker else ""
    return (
        "from siorf.extensions.plugin_base import SIORFPlugin\n" + side_effect +
        f"__plugin_metadata__ = {{'name': {name!r}, 'version': {version!r}, 'dependencies': {list(deps)!r}}}\n"
        f"class P(SIORFPlugin):\n"
        f"    def __init__(self, config=None):\n"
        f"        super().__init__(config)\n"
        f"        self.name = {name!r}\n"
        f"        self.version = {version!r}\n"
        f"    def get_info(self):\n"
        f"        return {{'name': self.name, 'version': self.version}}\n"
    )


def write(directory, files):
    directory.mkdir(exist_ok=True)
    for name, text in files.items():
        (directory / name).write_bytes(text.encode())
    return directory


def test_browsing_never_executes_and_reports_bad_files(tmp_path):
    marker = tmp_path / "marker"
    d = write(tmp_path / "plugins", {
        "good.py": plugin("Good", "2.1.0", marker=marker), "broken.py": "def (:\n",
        "helper.py": "x = 1\n", "dynamic.py": "__plugin_metadata__ = dict(name='x')\n",
        "huge.py": "#" * (600 * 1024), "deep.py": "x = " + "(" * 5000 + ")" * 5000,
    })
    entries = {e["file"]: e for e in ExtensionMarketplace(d).catalog()["entries"]}
    assert not marker.exists()
    good = entries["good.py"]
    assert good["installable"] and good["name"] == "Good" and good["version"] == "2.1.0"
    assert good["sha256"] == hashlib.sha256((d / "good.py").read_bytes()).hexdigest()
    assert all(not entries[n]["installable"] and entries[n]["errors"] for n in
               ("broken.py", "helper.py", "dynamic.py", "huge.py", "deep.py"))


def test_dependency_order_versions_and_cycles(tmp_path):
    d = write(tmp_path / "plugins", {
        "a.py": plugin("A", deps=["B>=1,<2", "C"]), "b1.py": plugin("B", "1.4.0", ["C"]),
        "b2.py": plugin("B", "2.0.0"), "c.py": plugin("C"),
        "x.py": plugin("X", deps=["Y"]), "y.py": plugin("Y", deps=["X"]), "self.py": plugin("S", deps=["S"]),
        "m.py": plugin("M", deps=["Nope", "C>=9"]),
        "k.py": plugin("K", deps=["C", "L"]), "l.py": plugin("L", deps=["C>1.0"]),
    })
    market = ExtensionMarketplace(d)
    ok = market.resolve("a.py")
    assert ok["resolvable"] and [(o["name"], o["version"]) for o in ok["order"]] == [
        ("C", "1.0.0"), ("B", "1.4.0"), ("A", "1.0.0")]
    cycle = market.resolve("x.py")
    assert not cycle["resolvable"] and cycle["cycles"] == [["X", "Y", "X"]]
    assert market.resolve("self.py")["cycles"] == [["S", "S"]]
    assert [m["requirement"] for m in market.resolve("m.py")["missing"]] == ["Nope", "C>=9"]
    assert market.resolve("k.py")["conflicts"][0]["requirement"] == "C>1.0"
    with pytest.raises(KeyError):
        market.resolve("../a.py")


def test_long_dependency_chain_does_not_recurse(tmp_path):
    d = write(tmp_path / "plugins", {f"p{i:03}.py": plugin(f"P{i}", deps=[f"P{i + 1}"] if i < 149 else ["P0"])
                                     for i in range(150)})
    result = ExtensionMarketplace(d).resolve("p000.py")
    assert len(result["order"]) == 150 and result["cycles"]


def test_version_comparison():
    assert version_key("1.0") == version_key("1.0.0") and version_key("1.0.0-rc1") < version_key("1.0.0")
    assert satisfies("1.10.0", [(">", "1.9")])


def test_allowlist_gates_the_loader_without_executing(tmp_path):
    marker = tmp_path / "marker"
    d = write(tmp_path / "plugins", {"p.py": plugin("P1", marker=marker)})
    digest = hashlib.sha256((d / "p.py").read_bytes()).hexdigest()
    for blocked in ([], ["0" * 64], "garbage", 5):
        assert PluginLoader(str(d), sha256_allowlist=blocked).load_plugin(str(d / "p.py")) is None
        assert not marker.exists()
    assert PluginManager({"plugin_directory": str(d), "sha256_allowlist": []}).list_plugins() == []
    assert not marker.exists()
    assert ExtensionMarketplace(d, []).catalog()["entries"][0]["allowlist"] == "not_listed"
    manager = PluginManager({"plugin_directory": str(d), "sha256_allowlist": [digest.upper()]})
    assert [p["name"] for p in manager.list_plugins()] == ["P1"] and marker.exists()


def test_no_allowlist_keeps_existing_behaviour(tmp_path):
    d = write(tmp_path / "plugins", {"p.py": plugin("P1")})
    assert PluginLoader(str(d)).load_plugin(str(d / "p.py")).name == "P1"


def test_routes(tmp_path, monkeypatch):
    marker = tmp_path / "marker"
    d = write(tmp_path / "plugins", {"p.py": plugin("P1", marker=marker)})
    manager = PluginManager({"plugin_directory": str(d), "auto_load": False})
    monkeypatch.setattr(extensions, "_plugin_manager", manager)
    app = FastAPI()
    app.include_router(extension_catalog.router)
    state = {"role": "operator"}
    app.dependency_overrides[get_current_user_dependency] = lambda: {
        "permissions": [p.value for p in get_permissions_for_role(state["role"])]}
    client = TestClient(app)
    body = client.get("/api/v1/extension-catalog").json()
    assert body["entries"][0]["file"] == "p.py" and body["entries"][0]["loaded_version"] is None
    assert str(d) not in str(body)
    assert client.get("/api/v1/extension-catalog/resolve", params={"file": "p.py"}).json()["resolvable"]
    assert client.get("/api/v1/extension-catalog/resolve", params={"file": "no.py"}).status_code == 404
    assert not marker.exists()
    state["role"] = "viewer"
    assert client.get("/api/v1/extension-catalog").status_code == 403
    monkeypatch.setattr(extensions, "_plugin_manager", None)
    state["role"] = "operator"
    assert client.get("/api/v1/extension-catalog").status_code == 503
