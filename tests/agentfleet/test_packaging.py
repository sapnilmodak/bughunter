"""The release builder produces a reproducible archive whose signed manifest the control plane accepts and the real agent applies; the SBOM lists what is installed."""
import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization

from tests.agentfleet.conftest import LEAD, ROOT

pytestmark = pytest.mark.asyncio
PACK = os.path.join(ROOT, "agent", "packaging")


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(PACK, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def retarget(tmp_path, version):
    """A copy of the agent package declaring another version (the builder reads the package it sits next to)."""
    root = tmp_path / f"src{version}"
    shutil.copytree(os.path.join(ROOT, "agent", "anaveshak_agent"), root / "anaveshak_agent", ignore=shutil.ignore_patterns("__pycache__"))
    init = root / "anaveshak_agent" / "__init__.py"
    init.write_text(init.read_text().replace('VERSION = "1.0.0"', f'VERSION = "{version}"'))
    (root / "packaging").mkdir()
    for f in os.listdir(PACK):
        if f.endswith(".py"):
            shutil.copy(os.path.join(PACK, f), root / "packaging" / f)
    return root


def test_archive_is_byte_for_byte_reproducible_and_contains_only_the_package(tmp_path):
    root = retarget(tmp_path, "1.4.0")
    spec = importlib.util.spec_from_file_location("br", root / "packaging" / "build_release.py")
    br = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(br)
    a, b = br.build_archive(), br.build_archive()
    assert a == b
    import io, tarfile
    names = [m.name for m in tarfile.open(fileobj=io.BytesIO(a), mode="r:gz").getmembers()]
    assert names == sorted(names) and all(n.startswith("anaveshak_agent/") for n in names) and "anaveshak_agent/__init__.py" in names
    assert not any(n.endswith((".pyc", ".pem", ".key")) for n in names)
    for m in tarfile.open(fileobj=io.BytesIO(a), mode="r:gz").getmembers():
        assert m.mtime == 0 and m.uid == 0 and m.mode == 0o644


async def test_built_release_is_accepted_by_the_server_and_applied_by_the_agent(ready, fleet, harness, keys, tmp_path):
    root = retarget(tmp_path, "1.4.0")
    out = tmp_path / "dist"
    pem = tmp_path / "rel.pem"
    pem.write_bytes(keys.rel_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    r = subprocess.run([sys.executable, str(root / "packaging" / "build_release.py"), "--channel", "stable", "--platform", "linux", "--key", str(pem), "--out", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    info = json.loads(r.stdout)
    assert info["publisher_public_key_pem"].strip() == keys.rel_pem.strip()
    data = open(info["artifact"], "rb").read()
    sig = open(info["signature"]).read()
    man = json.load(open(info["manifest"]))
    assert man["version"] == "1.4.0" and man["artifact_sha256"] == info["sha256"]
    v = subprocess.run([sys.executable, str(root / "packaging" / "build_release.py"), "--channel", "stable", "--platform", "linux", "--verify-only", "--out", str(out)], capture_output=True, text=True)
    assert v.returncode == 0 and "reproducible: True" in v.stdout
    await harness.cycle(ready.agent)
    rel = await fleet.register_release(ready.ws, LEAD, "1.4.0", "stable", "linux", data, sig, "rel-pub")
    dep = await fleet.create_deployment(ready.ws, LEAD, rel["release_id"], ready.cid, "built", [100])
    await harness.cycle(ready.agent)
    await harness.cycle(ready.agent)
    assert ready.agent.updates.selected_version() == "1.4.0" and ready.agent.updates.running_version() == "1.0.0"
    assert (await fleet.get_deployment(ready.ws, LEAD, dep["deployment_id"]))["counts"] == {"applied": 1}


def test_builder_refuses_to_run_without_a_key(tmp_path):
    r = subprocess.run([sys.executable, os.path.join(PACK, "build_release.py"), "--channel", "stable", "--platform", "linux", "--out", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode != 0 and "--key is required" in (r.stderr + r.stdout)


def test_sbom_lists_the_agent_files_and_cryptography():
    r = subprocess.run([sys.executable, os.path.join(PACK, "sbom.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    bom = json.loads(r.stdout)
    assert bom["bomFormat"] == "CycloneDX" and bom["metadata"]["component"]["name"] == "anaveshak-agent"
    assert any(c["name"].lower() == "cryptography" for c in bom["components"])
    assert any(p["name"] == "file:anaveshak_agent/policy.py" for p in bom["metadata"]["component"]["properties"])


def test_install_scripts_are_explicit_and_do_not_hide_or_auto_start():
    inst = open(os.path.join(PACK, "install.sh")).read()
    import re
    executed = [l for l in inst.splitlines() if l.strip() and not l.lstrip().startswith(("#", "echo"))]
    assert not [l for l in executed if re.search(r"systemctl\s+(enable|start|restart)", l)], "the installer never enables or starts the service"
    assert not [l for l in executed if "enroll" in l and "anaveshak_agent" in l], "the installer never enrolls"
    assert "sha256sum -c" in inst and "https://" in inst
    svc = open(os.path.join(PACK, "anaveshak-agent.service")).read()
    for must in ("NoNewPrivileges=yes", "User=anaveshak", "ProtectSystem=strict", "CapabilityBoundingSet=", "ReadWritePaths=/var/lib/anaveshak"):
        assert must in svc
    un = open(os.path.join(PACK, "uninstall.sh")).read()
    assert "REVOKE" in un.upper() and "rm -rf /var/lib/anaveshak" in un
