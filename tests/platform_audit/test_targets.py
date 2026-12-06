"""Multi-target platform audit: safe acquisition of a target (ZIP / git / folder), project-agnostic discovery, and per-target triage."""
import io
import os
import stat
import textwrap
import time
import zipfile

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import platform_audit as pa
from siorf.platform_audit import targets as tg
from siorf.platform_audit.scanner import RepoScanner
from siorf.platform_audit.service import AuditError, PlatformAuditService
from siorf.storage.database import Database


def write_project(root):
    def w(rel, text):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    w("backend/main.py", '''
        from fastapi import FastAPI, Depends
        app = FastAPI()
        @app.get("/health")
        def health(): ...
        @app.post("/items")
        def create_item(): ...
        @app.get("/me")
        def me(user=Depends(get_current_user)): ...
    ''')
    w("backend/flask_app.py", '''
        from flask import Flask
        app = Flask(__name__)
        @app.route("/orders", methods=["GET", "POST"])
        def orders(): ...
        @app.route("/secure")
        @login_required
        def secure(): ...
    ''')
    w("server/index.js", '''
        const express = require('express');
        const router = express.Router();
        router.get('/public', (req, res) => res.send('ok'));
        router.use(requireAuth);
        router.post('/api/orders', createOrder);
    ''')
    w("server/cats.controller.ts", '''
        @Controller('cats')
        export class CatsController {
          @Get()
          findAll() {}
          @UseGuards(AuthGuard)
          @Post('create')
          create() {}
        }
    ''')
    w("db/schema.sql", '''
        CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
        CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id));
    ''')
    w("web/package.json", '{"dependencies": {"react": "^18.2.0", "left-pad": "*"}}')
    w("requirements.txt", "fastapi==0.110.0\nrequests>=2\n")
    w("web/app/dashboard/page.tsx", "export default function P(){return null}\n")
    w("web/app/(marketing)/about/page.tsx", "export default function A(){return null}\n")
    w("tests/test_main.py", "def test_a(): pass\ndef test_b(): pass\n")
    w("Dockerfile", "FROM python\nCOPY . .\n")
    return root


@pytest.fixture
def project(tmp_path):
    return write_project(tmp_path / "allowed" / "proj")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("PLATFORM_AUDIT_ALLOWED_ROOTS", str(tmp_path / "allowed"))
    monkeypatch.setenv("PLATFORM_AUDIT_WORKDIR", str(tmp_path / "work"))
    (tmp_path / "allowed").mkdir(exist_ok=True)


def make_zip(project_root, wrap=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for p in sorted(project_root.rglob("*")):
            if p.is_file():
                arc = p.relative_to(project_root).as_posix()
                zf.write(p, f"{wrap}/{arc}" if wrap else arc)
    return buf.getvalue()


# ---------------------------------------------------------------- scanner: project-agnostic discovery
def test_generic_profile_is_chosen_and_discovers_routes(project):
    sc = RepoScanner(project)
    assert sc.profile == "generic"
    eps = {(e["method"], e["path"]): e for e in sc.api_endpoints()}
    assert {k: v["auth_required"] for k, v in eps.items()} == {
        ("GET", "/health"): False, ("POST", "/items"): False, ("GET", "/me"): True,            # FastAPI: Depends(get_current_user)
        ("GET", "/orders"): False, ("POST", "/orders"): False, ("GET", "/secure"): True,      # Flask: @login_required
        ("GET", "/public"): False, ("POST", "/api/orders"): True,                              # Express: router.use(requireAuth) before it
        ("GET", "/cats"): False, ("POST", "/cats/create"): True,                               # NestJS: @UseGuards
    }
    assert eps[("POST", "/items")]["evidence"][0]["sha256"] and eps[("POST", "/items")]["evidence"][0]["line_start"]
    assert eps[("POST", "/api/orders")]["auth_mechanism"] == "middleware" and eps[("POST", "/cats/create")]["auth_mechanism"] == "guard"


def test_generic_dependencies_database_tests_frontend_modules(project):
    sc = RepoScanner(project)
    deps = {(d["ecosystem"], d["name"]): d for d in sc.dependencies()}
    assert deps[("pypi", "fastapi")]["pinned"] is True and deps[("pypi", "requests")]["pinned"] is False
    assert ("npm", "react") in deps and deps[("npm", "left-pad")]["spec"] == "*"
    assert deps[("npm", "react")]["manifest"] == "web/package.json"            # nested manifests are found, not just the root
    db = sc.database()
    assert {t["name"] for t in db["tables"]} == {"users", "orders"}
    assert db["relationships"] == [{"from_table": "orders", "from_column": "user_id", "to_table": "users", "to_column": "id",
                                    "target_exists": True, "evidence": db["relationships"][0]["evidence"]}]
    tests = sc.tests()
    assert [(t["path"], t["test_count"]) for t in tests] == [("tests/test_main.py", 2)]
    assert {m["name"] for m in sc.frontend_modules()} == {"dashboard", "about"}     # (marketing) route group is not part of the URL
    mods = {m["name"]: m for m in sc.engines()}
    assert set(mods) == {"backend", "server", "web"} and mods["backend"]["category"] == "Python"
    assert sc.runtime_components()["middleware"] == []


def test_git_head_is_not_read_through_a_symlink(tmp_path):
    root = tmp_path / "r"
    (root / ".git").mkdir(parents=True)
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-CONTENT\n")
    try:
        os.symlink(secret, root / ".git" / "HEAD")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    repo = RepoScanner(root).repository()
    assert repo["head"] is None and repo["branch"] is None


# ---------------------------------------------------------------- targets: validation
def test_git_url_validation(monkeypatch):
    monkeypatch.setattr(tg, "_host_is_public", lambda h: True)
    assert tg.validate_git_url("https://github.com/org/repo.git/") == "https://github.com/org/repo.git"
    for bad in ["http://github.com/o/r", "git@github.com:o/r.git", "file:///etc/passwd", "ssh://github.com/o/r", "ext::sh -c id",
                "https://user:pw@github.com/o/r", "https://github.com:8443/o/r", "https://github.com/o/r with space", "", "-oProxyCommand=x"]:
        with pytest.raises(tg.TargetError):
            tg.validate_git_url(bad)
    monkeypatch.setenv("PLATFORM_AUDIT_GIT_HOSTS", "gitlab.com")
    with pytest.raises(tg.TargetError):
        tg.validate_git_url("https://github.com/o/r")


def test_git_url_blocks_internal_addresses(monkeypatch):
    monkeypatch.delenv("PLATFORM_AUDIT_ALLOW_PRIVATE_GIT_HOSTS", raising=False)
    for url in ["https://127.0.0.1/o/r", "https://[::1]/o/r", "https://10.0.0.5/o/r", "https://169.254.169.254/latest/meta-data", "https://localhost/o/r"]:
        with pytest.raises(tg.TargetError):
            tg.validate_git_url(url)


def test_ref_validation():
    assert tg.validate_ref(None) is None and tg.validate_ref("  ") is None
    assert tg.validate_ref("release/1.2") == "release/1.2"
    for bad in ["--upload-pack=x", "-x", "a..b", "a b", "a;b", "x/", "$(id)"]:
        with pytest.raises(tg.TargetError):
            tg.validate_ref(bad)


def test_path_target_confined_to_allowed_roots(tmp_path, env, project, monkeypatch):
    assert tg.validate_path_target(str(project)) == project.resolve()
    outside = tmp_path / "outside"
    outside.mkdir()
    for bad, code in [(str(outside), 403), (str(tmp_path), 403), (str(project / ".." / ".." / "outside"), 403), (str(project / "nope"), 404)]:
        with pytest.raises(tg.TargetError) as e:
            tg.validate_path_target(bad)
        assert e.value.status_code == code, bad
    monkeypatch.delenv("PLATFORM_AUDIT_ALLOWED_ROOTS")
    with pytest.raises(tg.TargetError) as e:
        tg.validate_path_target(str(project))
    assert e.value.status_code == 403                                           # disabled unless the operator opts in


def test_filesystem_root_is_never_an_allowed_root(monkeypatch, tmp_path):
    monkeypatch.setenv("PLATFORM_AUDIT_ALLOWED_ROOTS", os.path.abspath(os.sep))
    assert tg.allowed_roots() == []


# ---------------------------------------------------------------- targets: ZIP extraction safety
def zip_of(entries, symlink=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink[0])
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, symlink[1])
    p = io.BytesIO(buf.getvalue())
    return p


def extract(tmp_path, entries, **kw):
    arc = tmp_path / "a.zip"
    arc.write_bytes(zip_of(entries, **kw).getvalue())
    dest = tmp_path / "out"
    return tg.extract_zip(arc, dest), dest


def test_zip_rejects_traversal_and_absolute_paths(tmp_path, env):
    for name in ["../evil.txt", "a/../../evil.txt", "/etc/cron.d/evil", "C:/Windows/evil.txt", "..\\evil.txt"]:
        with pytest.raises(tg.TargetError):
            extract(tmp_path, {name: "x"})
    assert not (tmp_path / "evil.txt").exists()


def test_zip_skips_symlinks_unwraps_single_folder_and_rejects_empty(tmp_path, env):
    info, dest = extract(tmp_path, {"proj/app/main.py": "print(1)", "proj/README.md": "hi"}, symlink=("proj/link", "/etc/passwd"))
    assert info["files"] == 2 and (dest / "app" / "main.py").is_file() and (dest / "README.md").is_file()
    assert not (dest / "link").exists() and not (dest / "proj").exists()
    with pytest.raises(tg.TargetError):
        tg.extract_zip(tmp_path / "out" / "app" / "main.py", tmp_path / "x")      # not a zip
    (tmp_path / "e").mkdir()
    with pytest.raises(tg.TargetError):
        extract(tmp_path / "e", {"only_dir/": ""})                                # no files at all


def test_zip_wrapper_folder_named_like_a_child(tmp_path, env):
    _, dest = extract(tmp_path, {"app/app/x.py": "1", "app/y.py": "2"})
    assert (dest / "app" / "x.py").is_file() and (dest / "y.py").is_file()


def test_zip_bomb_is_refused(tmp_path, env, monkeypatch):
    monkeypatch.setenv("PLATFORM_AUDIT_MAX_UNPACKED_MB", "1")
    with pytest.raises(tg.TargetError):
        extract(tmp_path, {"big.txt": "0" * (3 * 1024 * 1024)})


# ---------------------------------------------------------------- targets: git clone mechanics (fake `git` so no network is needed)
@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as a fake git")
@pytest.mark.asyncio
async def test_clone_uses_hardened_command(tmp_path, monkeypatch):
    log = tmp_path / "args.log"
    fake = tmp_path / "bin" / "git"
    fake.parent.mkdir()
    fake.write_text(f'#!/bin/sh\necho "$@" > "{log}"\nfor last; do :; done\nmkdir -p "$last/.git/hooks" && echo hi > "$last/a.py"\n')
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    dest = tmp_path / "w" / "src"
    await tg.clone_git("https://github.com/o/r", "main", dest)
    args = log.read_text()
    assert "--depth 1" in args and "protocol.allow=never" in args and "protocol.https.allow=always" in args and "--no-recurse-submodules" in args
    assert "--branch main -- https://github.com/o/r" in args                  # `--` stops option parsing before the URL
    assert (dest / "a.py").is_file() and not (dest / ".git" / "hooks").exists()


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as a fake git")
@pytest.mark.asyncio
async def test_clone_failure_is_reported_and_cleaned(tmp_path, monkeypatch):
    fake = tmp_path / "bin" / "git"
    fake.parent.mkdir()
    fake.write_text('#!/bin/sh\necho "fatal: repository not found" >&2\nexit 128\n')
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    with pytest.raises(tg.TargetError) as e:
        await tg.clone_git("https://github.com/o/r", None, tmp_path / "w" / "src")
    assert e.value.status_code == 404 and not (tmp_path / "w" / "src").exists()


# ---------------------------------------------------------------- service: end-to-end runs against other projects
async def run_to_end(svc, **target):
    run = await svc.create_run("u1", None, target or None)
    await svc.start_run(run["run_id"], "u1")
    await svc.wait(run["run_id"])
    return await svc.get_run(run["run_id"])


@pytest.mark.asyncio
async def test_folder_target_runs_generic_audit(tmp_path, env, project, db):
    svc = PlatformAuditService(db, tmp_path / "platform-root")           # the platform root does not exist: it must not be used
    run = await run_to_end(svc, type="path", path=str(project))
    assert run["status"] == "completed", run
    assert run["target_type"] == "path" and run["scope_root"] == "proj" and run["target_ref"] is None      # server path is not exposed
    s = await svc.summary(run["run_id"])
    assert s["profile"] == "generic" and s["target"]["type"] == "path" and s["languages"]["Python"] >= 2
    assert s["api_endpoints"] == 10 and s["database_tables"] == 2 and s["test_files"] == 1 and s["tests_discovered"] == 2
    assert s["frontend_modules"] == 2 and s["dependencies"] == 4
    f = (await svc.list_findings(run["run_id"], None, None, None, None, 100, 0, "severity_rank", False))["items"]
    titles = {x["title"] for x in f}
    assert any("Routes without a recognised auth control in main.py" in t for t in titles)
    assert not any("/health" in x["description"] for x in f if x["kind"] == "finding")      # public-by-design routes are not findings
    assert {x["verification_status"] for x in f if x["fingerprint"].startswith("auth:")} == {"INFERRED"}      # name-based auth detection is never "verified"
    debt = {x["fingerprint"] for x in f if x["kind"] == "technical_debt"}
    assert {"debt:no-lockfile:web/package.json", "debt:npm-wildcard-deps", "debt:docker-floating-base", "debt:no-ci"} <= debt
    assert "debt:no-tests" not in debt and "debt:schema-drift" not in debt and "debt:engines-no-tests" not in debt


@pytest.mark.asyncio
async def test_external_target_never_scans_the_platform_root(tmp_path, env, project, db):
    platform = tmp_path / "platform-root"
    (platform / "siorf/api/routers").mkdir(parents=True)
    (platform / "siorf/api/routers/p.py").write_text('from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/platform-only")\ndef x(): ...\n')
    svc = PlatformAuditService(db, platform)
    run = await run_to_end(svc, type="path", path=str(project))
    paths = {a["path"] for a in (await svc.list_apis(run["run_id"], None, None, None, 100, 0, "path", False))["items"]}
    assert "/platform-only" not in paths and "/items" in paths
    own = await run_to_end(svc)                                         # default target is still this platform
    own_paths = {a["path"] for a in (await svc.list_apis(own["run_id"], None, None, None, 100, 0, "path", False))["items"]}
    assert own_paths == {"/platform-only"} and own["target_type"] == "self"


@pytest.mark.asyncio
async def test_triage_is_inherited_only_within_the_same_target(tmp_path, env, project, db):
    other = write_project(tmp_path / "allowed" / "other")
    svc = PlatformAuditService(db, tmp_path / "platform-root")

    async def auth_finding(run):
        items = (await svc.list_findings(run["run_id"], "finding", None, None, None, 50, 0, "severity_rank", False))["items"]
        return next(i for i in items if i["fingerprint"] == "auth:backend/main.py")

    a1 = await run_to_end(svc, type="path", path=str(project))
    f = await auth_finding(a1)
    await svc.update_finding(f["finding_id"], "false_positive", "reviewed: fronted by the gateway", "u1")
    a2 = await run_to_end(svc, type="path", path=str(project))
    assert (await auth_finding(a2))["status"] == "false_positive"       # same target: decision survives the re-audit
    b = await run_to_end(svc, type="path", path=str(other))
    assert (await auth_finding(b))["status"] == "open"                  # different target, same fingerprint: must NOT be silenced


@pytest.mark.asyncio
async def test_upload_run_is_cleaned_up_and_not_retryable_after_cleanup(tmp_path, env, project, db):
    svc = PlatformAuditService(db, tmp_path / "platform-root")
    archive = tmp_path / "up.zip"
    archive.write_bytes(make_zip(project, wrap="myproj-main"))
    run = await svc.create_upload_run("u1", None, "../../My Project.zip", archive)
    assert run["target_type"] == "upload" and run["scope_root"] == "My Project"      # filename is reduced to a safe label
    assert tg.run_dir(run["run_id"]).joinpath("src").is_dir()
    await svc.start_run(run["run_id"], "u1")
    await svc.wait(run["run_id"])
    done = await svc.get_run(run["run_id"])
    assert done["status"] == "completed" and (await svc.summary(run["run_id"]))["api_endpoints"] == 10
    assert not tg.run_dir(run["run_id"]).exists()                       # source tree removed once the run finished


@pytest.mark.asyncio
async def test_failed_target_fetch_marks_run_failed_with_reason(tmp_path, env, db):
    svc = PlatformAuditService(db, tmp_path / "platform-root")
    run = await svc.create_run("u1")                                    # a self run whose root is missing fails loudly, not silently
    await svc.start_run(run["run_id"], "u1")
    await svc.wait(run["run_id"])
    assert (await svc.get_run(run["run_id"]))["status"] == "failed"
    up = await svc.create_upload_run("u1", None, "p.zip", _write(tmp_path / "p.zip", make_zip(write_project(tmp_path / "pp"))))
    tg.cleanup_run_dir(up["run_id"])                                    # simulates the unpacked tree having been garbage-collected
    await svc.start_run(up["run_id"], "u1")
    await svc.wait(up["run_id"])
    r = await svc.get_run(up["run_id"])
    assert r["status"] == "failed" and "upload the archive again" in r["error"]


def _write(path, data):
    path.write_bytes(data)
    return path


@pytest.mark.asyncio
async def test_invalid_targets_are_rejected_before_a_run_exists(tmp_path, env, db):
    svc = PlatformAuditService(db, tmp_path / "platform-root")
    for target in [{"type": "git", "url": "http://github.com/o/r"}, {"type": "path", "path": str(tmp_path)}, {"type": "upload"}, {"type": "bogus"}]:
        with pytest.raises(AuditError):
            await svc.create_run("u1", None, target)
    assert (await svc.list_runs(10, 0))["total"] == 0


# ---------------------------------------------------------------- HTTP
BASE = "/api/v1/platform-audit"


@pytest.fixture
def client(tmp_path, env, monkeypatch):
    monkeypatch.setenv("PLATFORM_AUDIT_ROOT", str(tmp_path / "platform-root"))
    (tmp_path / "platform-root").mkdir()
    monkeypatch.setattr(pa, "_service", None)
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_perms: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        perms = x_test_perms.split(",") if x_test_perms else [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]
        return {"user_id": f"u-{x_test_role}", "permissions": perms}

    async def fake_db():
        if "db" not in holder:
            holder["db"] = Database(str(tmp_path / "api.db"))
            await holder["db"].connect()
        return holder["db"]

    app = FastAPI()
    app.include_router(pa.router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        yield c


A = {"X-Test-Role": "admin"}


def wait_done(client, rid):
    for _ in range(150):
        r = client.get(f"{BASE}/runs/{rid}", headers=A).json()
        if r["status"] not in ("queued", "running"):
            return r
        time.sleep(0.1)
    raise AssertionError("run did not finish")


def test_upload_audit_over_http(client, project):
    z = make_zip(project)
    r = client.post(f"{BASE}/runs/upload?filename=proj.zip", content=z, headers={**A, "Content-Type": "application/zip"})
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["target_type"] == "upload" and run["scope_root"] == "proj"
    assert client.post(f"{BASE}/runs/{run['run_id']}/start", headers=A).status_code == 202
    assert wait_done(client, run["run_id"])["status"] == "completed"
    s = client.get(f"{BASE}/summary?run_id={run['run_id']}", headers=A).json()
    assert s["profile"] == "generic" and s["target"]["type"] == "upload" and s["api_endpoints"] == 10
    runs = client.get(f"{BASE}/runs", headers=A).json()["items"]
    assert runs[0]["target_type"] == "upload"


def test_upload_rejections(client, project, monkeypatch):
    z = make_zip(project)
    hdr = {**A, "Content-Type": "application/zip"}
    assert client.post(f"{BASE}/runs/upload?filename=proj.tar.gz", content=z, headers=hdr).status_code == 422
    assert client.post(f"{BASE}/runs/upload?filename=empty.zip", content=b"", headers=hdr).status_code == 422
    assert client.post(f"{BASE}/runs/upload?filename=bad.zip", content=b"this is not a zip", headers=hdr).status_code == 422
    monkeypatch.setenv("PLATFORM_AUDIT_MAX_UPLOAD_MB", "1")
    assert client.post(f"{BASE}/runs/upload?filename=big.zip", content=b"0" * (2 * 1024 * 1024), headers=hdr).status_code == 413
    traversal = zip_of({"../evil.py": "x"}).getvalue()
    assert client.post(f"{BASE}/runs/upload?filename=t.zip", content=traversal, headers=hdr).status_code == 422
    assert client.get(f"{BASE}/runs", headers=A).json()["total"] == 0               # nothing was created by any rejected upload


def test_external_targets_need_manage_permission_and_valid_input(client, project):
    run_only = {"X-Test-Role": "admin", "X-Test-Perms": "platform_audit:run,platform_audit:read"}
    z = make_zip(project)
    assert client.post(f"{BASE}/runs/upload?filename=p.zip", content=z, headers=run_only).status_code == 403
    assert client.post(f"{BASE}/runs", json={"type": "path", "path": str(project)}, headers=run_only).status_code == 403
    assert client.post(f"{BASE}/runs", json={}, headers=run_only).status_code == 201                  # own-platform audit still needs only `run`
    assert client.post(f"{BASE}/runs", json={"type": "git", "url": "file:///etc"}, headers=A).status_code == 422
    assert client.post(f"{BASE}/runs", json={"type": "nonsense"}, headers=A).status_code == 422
    assert client.post(f"{BASE}/runs", json={"type": "path", "path": "/etc"}, headers=A).status_code == 403
    ok = client.post(f"{BASE}/runs", json={"type": "path", "path": str(project)}, headers=A)
    assert ok.status_code == 201 and ok.json()["target_ref"] is None
    assert client.post(f"{BASE}/runs/upload?filename=p.zip", content=z, headers={"X-Test-Role": "auditor"}).status_code == 403


def test_config_reports_what_targets_are_available(client, project):
    cfg = client.get(f"{BASE}/config", headers=A).json()
    t = cfg["targets"]
    assert t["types"]["self"] is True and t["types"]["upload"] is True and t["types"]["path"] is True
    assert t["allowed_root_names"] == ["allowed"] and t["limits"]["max_upload_mb"] >= 1
    assert cfg["client_supplied_paths_accepted"] is True
