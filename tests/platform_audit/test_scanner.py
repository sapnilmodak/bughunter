"""Scanner tests run against a synthetic mini-repo, never the live repository."""
import os
import textwrap

import pytest

from siorf.platform_audit.scanner import Cancelled, RepoBoundaryError, RepoScanner


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")
    return p


@pytest.fixture
def repo(tmp_path):
    w(tmp_path, "siorf/api/routers/items.py", '''
        from fastapi import APIRouter, Depends, Header
        from siorf.api.auth.dependencies import require_permission
        from siorf.api.auth.rbac import Permission
        router = APIRouter(prefix="/api/v1/items")
        READ = Depends(require_permission(Permission.SCANS_READ))

        @router.get("")
        async def list_items(user=READ): ...

        @router.post("/x", response_model=dict)
        async def create(u=Depends(require_permission(Permission.SCANS_CREATE))): ...

        @router.post("/open")
        async def open_route(): ...

        @router.post("/hook")
        async def hook(sig: str = Header(None, alias="Stripe-Signature")): ...

        @router.post("/slack")
        async def slack(request, x_slack_signature: str = Header(None)): ...
    ''')
    w(tmp_path, "siorf/svc.py", '''
        SQL = """CREATE TABLE IF NOT EXISTS parent (id TEXT PRIMARY KEY, name TEXT NOT NULL)"""
        SQL2 = """CREATE TABLE IF NOT EXISTS child (id TEXT PRIMARY KEY, parent_id TEXT NOT NULL REFERENCES parent(id), n REAL)"""
        IDX = "CREATE INDEX IF NOT EXISTS ix_child_parent ON child(parent_id)"
    ''')
    w(tmp_path, "alembic/versions/001_a.py", "revision = '001'\ndown_revision = None\ndef upgrade(): pass\ndef downgrade(): pass\n")
    w(tmp_path, "alembic/versions/002_b.py", "revision: str = '002'\ndown_revision: str = '001'\ndef upgrade(): pass\n")
    w(tmp_path, "frontend/app/(dashboard)/items/page.tsx", "import { x } from '@/lib/api/items';\nimport { y } from '@/lib/api/missing';\n")
    w(tmp_path, "frontend/app/(dashboard)/static/page.tsx", "export default function P(){return null}\n")
    # API client reached only through feature components (two hops), the way large pages are usually structured
    w(tmp_path, "frontend/app/(dashboard)/composed/page.tsx", "import { View } from '@/components/features/composed/View';\nexport default function P(){return null}\n")
    w(tmp_path, "frontend/components/features/composed/View.tsx", "import { Table } from './Table';\nimport { useQuery } from '@tanstack/react-query';\n")
    w(tmp_path, "frontend/components/features/composed/Table.tsx", "import { itemsApi } from '@/lib/api/items';\n")
    # an import that tries to leave the repository must be ignored, not followed
    w(tmp_path, "frontend/app/(dashboard)/escape/page.tsx", "import x from '../../../../../../../../etc/passwd';\nexport default function P(){return null}\n")
    w(tmp_path, "frontend/lib/api/items.ts", "export const x = 1;\n")
    w(tmp_path, "tests/test_a.py", "import pytest\ndef test_one(): pass\n@pytest.mark.skip\ndef test_two(): pass\n")
    w(tmp_path, "Dockerfile", "FROM python:3.11\nCMD [\"x\"]\n")
    w(tmp_path, ".env", "SECRET_KEY=do-not-read\n")
    return tmp_path


def test_route_discovery_auth_detection(repo):
    eps = {(e["method"], e["path"]): e for e in RepoScanner(repo).api_endpoints()}
    assert eps[("GET", "/api/v1/items")]["auth_required"] and eps[("GET", "/api/v1/items")]["permission"] == "SCANS_READ"  # via module constant
    assert eps[("POST", "/api/v1/items/x")]["permission"] == "SCANS_CREATE" and eps[("POST", "/api/v1/items/x")]["has_response_model"]
    assert eps[("POST", "/api/v1/items/open")]["auth_mechanism"] == "none"
    assert eps[("POST", "/api/v1/items/hook")]["auth_mechanism"] == "signature"
    assert eps[("POST", "/api/v1/items/slack")]["auth_mechanism"] == "signature"   # declared x_slack_signature header
    assert all(e["evidence"][0]["sha256"] for e in eps.values())


def test_routes_on_the_app_object_and_websockets_are_discovered(tmp_path):
    w(tmp_path, "siorf/api/routers/a.py", 'from fastapi import APIRouter\nrouter = APIRouter(prefix="/api/v1/a")\n@router.get("/x")\nasync def x(): ...\n')
    w(tmp_path, "siorf/api/server.py", '''
        def create_app():
            app = object()
            @app.get("/api/v1/health")
            async def health(): ...
            @app.get("/favicon.ico")
            async def icon(): ...
            return app
    ''')
    w(tmp_path, "siorf/api/websocket/router.py", '''
        from fastapi import APIRouter, Query
        router = APIRouter()

        @router.websocket("/ws/scans/{scan_id}")
        async def scans_ws(websocket, scan_id: str, token: str = Query(...)):
            payload = verify_token(token, token_type="access")
            if not check_permission(payload.get("permissions"), Permission.SCANS_READ):
                return

        @router.websocket("/ws/open")
        async def open_ws(websocket):
            await websocket.accept()
    ''')
    eps = {(e["method"], e["path"]): e for e in RepoScanner(tmp_path).api_endpoints()}
    assert ("GET", "/api/v1/health") in eps and ("GET", "/favicon.ico") in eps and ("GET", "/api/v1/a/x") in eps
    ws = eps[("WEBSOCKET", "/ws/scans/{scan_id}")]
    assert ws["auth_mechanism"] == "in_handler" and ws["auth_required"] and ws["permission"] == "SCANS_READ"
    assert ws["request_schema"]["params"] == [{"name": "scan_id", "in": "path", "type": "str"}, {"name": "token", "in": "query", "type": "str"}]  # WebSocket arg excluded
    assert eps[("WEBSOCKET", "/ws/open")]["auth_mechanism"] == "none" and not eps[("WEBSOCKET", "/ws/open")]["auth_required"]


def test_database_discovery(repo):
    db = RepoScanner(repo).database()
    t = {x["name"]: x for x in db["tables"]}
    assert t["child"]["foreign_keys"] == [{"column": "parent_id", "ref_table": "parent", "ref_column": "id"}]
    assert t["parent"]["primary_key"] == ["id"] and t["child"]["indexes"][0]["name"] == "ix_child_parent"
    assert db["relationships"][0]["target_exists"] is True
    revs = {m["revision"]: m for m in db["migrations"]}
    assert set(revs) == {"001", "002"}                 # annotated form parsed
    assert db["migration_chain_breaks"] == []
    assert revs["001"]["has_downgrade"] and not revs["002"]["has_downgrade"]


def test_frontend_status_inputs(repo):
    mods = {m["name"]: m for m in RepoScanner(repo).frontend_modules()}
    assert mods["items"]["api_clients"] == ["items"] and mods["items"]["unresolved_api_imports"] == ["missing"]
    assert mods["static"]["api_clients"] == []
    assert mods["composed"]["api_clients"] == ["items"] and mods["composed"]["unresolved_api_imports"] == []     # found via components
    assert mods["escape"]["api_clients"] == []                                                                  # no traversal out of the root


def test_static_test_discovery(repo):
    t = RepoScanner(repo).tests()
    assert t[0]["test_count"] == 2 and t[0]["statically_skipped"] == 1


def test_data_dirs_skipped_only_at_root_not_nested_source_packages(tmp_path):
    """Regression: 'storage' once matched siorf/storage (the DB layer) and hid its tables from every audit."""
    w(tmp_path, "storage/uploads/data.py", "X = 'CREATE TABLE IF NOT EXISTS leaked (id TEXT PRIMARY KEY)'\n")
    w(tmp_path, "logs/x.py", "pass\n")
    w(tmp_path, "siorf/storage/db.py", "X = 'CREATE TABLE IF NOT EXISTS real_t (id TEXT PRIMARY KEY)'\n")
    w(tmp_path, "siorf/logs/handler.py", "pass\n")
    rels = {RepoScanner(tmp_path).rel(f) for f in RepoScanner(tmp_path).files()}
    assert "siorf/storage/db.py" in rels and "siorf/logs/handler.py" in rels
    assert "storage/uploads/data.py" not in rels and "logs/x.py" not in rels
    assert [t["name"] for t in RepoScanner(tmp_path).database()["tables"]] == ["real_t"]


def test_evidence_hash_is_identical_across_line_endings_but_not_across_edits(tmp_path):
    """A review pinned on a CRLF Windows checkout must still match the LF Linux checkout of the same commit."""
    a = tmp_path / "a.py"
    b = tmp_path / "b.py"
    a.write_bytes(b"x = 1\r\ny = 2\r\n")
    b.write_bytes(b"x = 1\ny = 2\n")
    sc = RepoScanner(tmp_path)
    assert sc.sha(a) == sc.sha(b) != ""
    b.write_bytes(b"x = 1\ny = 3\n")
    assert RepoScanner(tmp_path).sha(b) != sc.sha(a)                       # a real edit still changes the hash
    bin1, bin2 = tmp_path / "1.bin", tmp_path / "2.bin"
    bin1.write_bytes(b"\x00\x01\r\n\x02")
    bin2.write_bytes(b"\x00\x01\n\x02")
    assert RepoScanner(tmp_path).sha(bin1) != RepoScanner(tmp_path).sha(bin2)   # binary data is not altered


def test_env_files_never_read_or_listed(repo):
    s = RepoScanner(repo)
    assert not any(f.name.startswith(".env") for f in s.files())


def test_path_traversal_rejected(repo):
    with pytest.raises(RepoBoundaryError):
        RepoScanner(repo).safe("../../etc/passwd")
    with pytest.raises(RepoBoundaryError):
        RepoScanner(repo / "does-not-exist")


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privileges on Windows")
def test_symlinks_not_followed(repo, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "leak.py").write_text("x=1")
    os.symlink(outside, repo / "link")
    assert not any("leak.py" in str(f) for f in RepoScanner(repo).files())


def test_cancellation_is_cooperative(repo):
    with pytest.raises(Cancelled):
        RepoScanner(repo, cancel_check=lambda: True).files()


def test_deployment_root_user_detection(repo):
    d = RepoScanner(repo).deployment()
    assert d["dockerfiles"][0]["runs_as_root"] is True


def test_final_stage_user_and_entrypoint_privilege_drop(tmp_path):
    def df(rel, text):
        w(tmp_path, rel, text)
    # 1) USER only in an early stage must not count for the final stage
    df("a/Dockerfile", "FROM node AS build\nUSER node\nFROM nginx\nCMD [\"x\"]\n")
    # 2) final stage inherits USER from the earlier stage it is based on
    df("b/Dockerfile", "FROM node AS base\nUSER node\nFROM base\nCMD [\"x\"]\n")
    # 3) a word 'USER ' in a comment is not a directive
    df("c/Dockerfile", "# USER app would be nice\nFROM debian\nCMD [\"x\"]\n")
    # 4) root start + entrypoint that drops privileges is NOT flagged
    df("d/Dockerfile", "FROM debian\nENTRYPOINT [\"/app/entrypoint.sh\"]\n")
    df("d/entrypoint.sh", "#!/bin/sh\nexec setpriv --reuid=10001 --regid=10001 --init-groups \"$0\"\n")
    # 5) entrypoint script that does not drop privileges IS flagged
    df("e/Dockerfile", "FROM debian\nENTRYPOINT [\"/app/entrypoint.sh\"]\n")
    df("e/entrypoint.sh", "#!/bin/sh\nexec uvicorn app\n")
    got = {x["file"].split("/")[0]: x for x in RepoScanner(tmp_path).deployment()["dockerfiles"]}
    assert got["a"]["runs_as_root"] is True
    assert got["b"]["runs_as_root"] is False and got["b"]["final_user"] == "node"
    assert got["c"]["runs_as_root"] is True
    assert got["d"]["runs_as_root"] is False and got["d"]["drops_privileges_in_entrypoint"] is True
    assert got["e"]["runs_as_root"] is True
