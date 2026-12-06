"""Upload/read of test reports over HTTP with the real RBAC, service and storage; plus the Alembic 061 migration."""
import hashlib
import importlib.util
import json
import sqlite3
import time
from pathlib import Path

import pytest

from siorf.platform_audit import result_reports as rr
from tests.platform_audit.test_api import H, client  # noqa: F401  (fixture: synthetic repo + real RBAC)

BASE = "/api/v1/platform-audit"
ROUTER = "siorf/api/routers/a.py"                       # the one router of the synthetic repo
COMMIT = "a" * 40


def junit(b_fails: bool, secret: str = "") -> bytes:
    fail = f'<failure message="assert 1 == 2 {secret}">trace</failure>' if b_fails else ""
    return f'<testsuites><testsuite name="s"><testcase classname="tests.t" name="a" time="1"/><testcase classname="tests.t" name="b" time="1">{fail}</testcase></testsuite></testsuites>'.encode()


LCOV = f"SF:/app/{ROUTER}\nDA:1,1\nDA:2,0\nend_of_record\nSF:elsewhere/z.py\nDA:1,1\nend_of_record\n".encode()


def completed_run(c, head=None, db_path=None) -> str:
    rid = c.post(f"{BASE}/runs", headers=H("admin")).json()["run_id"]
    c.post(f"{BASE}/runs/{rid}/start", headers=H("admin"))
    for _ in range(200):
        if c.get(f"{BASE}/runs/{rid}", headers=H("auditor")).json()["status"] not in ("queued", "running"):
            break
        time.sleep(0.05)
    assert c.get(f"{BASE}/runs/{rid}", headers=H("auditor")).json()["status"] == "completed"
    if head:
        con = sqlite3.connect(str(db_path))
        data = json.loads(con.execute("SELECT data FROM pa_items WHERE run_id=? AND kind='repository'", (rid,)).fetchone()[0])
        data["head"] = head
        con.execute("UPDATE pa_items SET data=? WHERE run_id=? AND kind='repository'", (json.dumps(data), rid))
        con.commit()
        con.close()
    return rid


def upload(c, rid, role="admin", junit_data=None, coverage=None, commit=None, files=None):
    if files is None:
        files = [("junit", ("junit.xml", junit_data if junit_data is not None else junit(True), "text/xml"))]
        if coverage is not None:
            files.append(("coverage", ("lcov.info", coverage, "text/plain")))
    return c.post(f"{BASE}/runs/{rid}/test-reports", headers=H(role) if role else {}, files=files,
                  data={"commit_id": commit} if commit else None)


def test_upload_and_read_permissions(client):  # noqa: F811
    rid = completed_run(client)
    assert upload(client, rid, role=None).status_code == 401
    for role in ("viewer", "auditor", "operator"):
        assert upload(client, rid, role=role).status_code == 403, role
    report = upload(client, rid).json()["report_id"]
    for url in (f"{BASE}/runs/{rid}/test-reports", f"{BASE}/test-reports/{report}", f"{BASE}/test-reports/{report}/coverage"):
        assert client.get(url).status_code == 401
        assert client.get(url, headers=H("viewer")).status_code == 403
        assert client.get(url, headers=H("auditor")).status_code == 200


def test_report_is_stored_with_provenance_and_audit_entry(client, tmp_path):  # noqa: F811
    rid = completed_run(client, head=COMMIT, db_path=tmp_path / "api.db")
    listing = client.get(f"{BASE}/runs/{rid}/test-reports", headers=H("auditor")).json()
    assert listing["total"] == 0 and listing["items"] == []                       # no report: nothing, not zeros
    data = junit(True, secret="password=topsecretvalue")
    res = upload(client, rid, junit_data=data, coverage=LCOV, commit=COMMIT[:10])
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["totals"] == {"tests": 2, "passed": 1, "failed": 1, "errors": 0, "skipped": 0, "duration_seconds": 2.0}
    assert body["uploaded_by"] == "u-admin" and body["uploaded_at"] > 0
    assert body["commit_id"] == COMMIT[:10] and body["run_commit"] == COMMIT and body["warnings"] == []
    assert body["files"][0]["sha256"] == hashlib.sha256(data).hexdigest() and body["files"][1]["format"] == "lcov"
    assert body["failures"][0]["name"] == "b" and "topsecretvalue" not in res.text and "key" not in body["failures"][0]
    assert body["comparison"] is None
    assert body["coverage"]["percent"] == pytest.approx(66.67) and body["coverage"]["matches"] == {"unambiguous": 1, "not_in_inventory": 1}
    assert body["routers"] == [{"router_file": ROUTER, "state": "has_data", "lines": 2, "covered": 1, "percent": 50.0, "report_path": f"app/{ROUTER}"}]
    files = client.get(f"{BASE}/test-reports/{body['report_id']}/coverage?match=unambiguous", headers=H("auditor")).json()
    assert files["total"] == 1 and files["items"][0]["inventory_path"] == ROUTER
    assert client.get(f"{BASE}/test-reports/{body['report_id']}/coverage?q=elsewhere", headers=H("auditor")).json()["total"] == 1
    assert client.get(f"{BASE}/test-reports/{body['report_id']}/coverage?match=bogus", headers=H("auditor")).status_code == 422
    events = client.get(f"{BASE}/events?run_id={rid}", headers=H("auditor")).json()["items"]
    ev = next(e for e in events if e["action"] == "test_report.uploaded")
    assert ev["actor"] == "u-admin" and body["files"][0]["sha256"] in ev["detail"]
    con = sqlite3.connect(str(tmp_path / "api.db"))
    assert "topsecretvalue" not in str(con.execute("SELECT * FROM pa_test_reports").fetchall())
    con.close()
    # static discovery is unchanged by an upload
    assert client.get(f"{BASE}/summary?run_id={rid}", headers=H("auditor")).json()["tests_passing"] is None


def test_commit_warnings(client, tmp_path):  # noqa: F811
    rid = completed_run(client, head=COMMIT, db_path=tmp_path / "api.db")
    assert "Commit mismatch" in upload(client, rid, commit="b" * 12).json()["warnings"][0]
    assert "No commit id" in upload(client, rid).json()["warnings"][0]
    other = completed_run(client)                                                # the synthetic repo has no .git
    assert "cannot be verified" in upload(client, other, commit=COMMIT).json()["warnings"][0]
    assert upload(client, rid, commit="main; rm -rf").status_code == 422


def test_comparison_with_previous_report_of_the_same_target(client, tmp_path):  # noqa: F811
    first, second = completed_run(client), completed_run(client)
    r1 = upload(client, first, junit_data=junit(False)).json()
    assert r1["routers"] is None and r1["coverage"] is None                      # coverage unknown
    cov = client.get(f"{BASE}/test-reports/{r1['report_id']}/coverage", headers=H("auditor")).json()
    assert cov["has_coverage"] is False and cov["total"] == 0
    time.sleep(0.02)
    r2 = upload(client, second, junit_data=junit(True)).json()
    c = r2["comparison"]
    assert c["previous"]["report_id"] == r1["report_id"] and c["previous"]["run_id"] == first
    assert c["newly_failing"]["count"] == 1 and c["newly_failing"]["tests"][0]["name"] == "b" and c["fixed"]["count"] == 0
    time.sleep(0.02)
    r3 = upload(client, second, junit_data=junit(False)).json()
    assert r3["comparison"]["previous"]["report_id"] == r2["report_id"] and r3["comparison"]["fixed"]["count"] == 1
    # a report of a different target is never used for comparison
    foreign = completed_run(client)
    con = sqlite3.connect(str(tmp_path / "api.db"))
    con.execute("UPDATE pa_runs SET scope_key='zip:else' WHERE run_id=?", (foreign,))
    con.commit()
    con.close()
    assert upload(client, foreign).json()["comparison"] is None


def test_rejections_store_nothing_and_are_logged(client, monkeypatch):  # noqa: F811
    rid = completed_run(client)
    xxe = b'<!DOCTYPE t [<!ENTITY x SYSTEM "file:///etc/passwd">]><testsuite><testcase name="&x;"/></testsuite>'
    res = upload(client, rid, junit_data=xxe)
    assert res.status_code == 422 and "DOCTYPE" in res.text and "root:" not in res.text
    assert upload(client, rid, coverage=b"nonsense").status_code == 422            # one bad file rejects the whole upload
    assert upload(client, rid, junit_data=b"").status_code == 422
    assert upload(client, rid, files=[("coverage", ("lcov.info", LCOV, "text/plain"))]).status_code == 422     # JUnit is required
    assert upload(client, rid, files=[("junit", (f"{i}.xml", junit(False), "text/xml")) for i in range(6)]).status_code == 422
    assert upload(client, rid, files=[("junit", ("a.xml", junit(False), "text/xml")), ("other", ("b", b"x", "text/plain"))]).status_code == 422
    assert client.post(f"{BASE}/runs/{rid}/test-reports", headers=H("admin"), json={"junit": "x"}).status_code == 415
    broken = client.post(f"{BASE}/runs/{rid}/test-reports", headers={**H("admin"), "Content-Type": "multipart/form-data; boundary=x"}, content=b"garbage")
    assert broken.status_code in (400, 422)
    monkeypatch.setattr(rr, "MAX_JUNIT_BYTES", 50)
    assert upload(client, rid).status_code == 413
    monkeypatch.setattr(rr, "MAX_UPLOAD_BYTES", 10)
    assert upload(client, rid, junit_data=b"x" * 200_000).status_code == 413        # refused on the declared length
    chunked = client.post(f"{BASE}/runs/{rid}/test-reports", headers={**H("admin"), "Content-Type": "multipart/form-data; boundary=x"},
                          content=(b"x" * 50_000 for _ in range(4)))                 # no Content-Length: refused while streaming
    assert chunked.status_code == 413
    assert client.get(f"{BASE}/runs/{rid}/test-reports", headers=H("auditor")).json()["total"] == 0
    events = client.get(f"{BASE}/events?run_id={rid}", headers=H("auditor")).json()["items"]
    assert any(e["action"] == "test_report.rejected" for e in events)


def test_run_state_and_unknown_ids(client):  # noqa: F811
    queued = client.post(f"{BASE}/runs", headers=H("admin")).json()["run_id"]
    assert upload(client, queued).status_code == 409
    assert upload(client, "does-not-exist").status_code == 404
    assert client.get(f"{BASE}/runs/does-not-exist/test-reports", headers=H("auditor")).status_code == 404
    assert client.get(f"{BASE}/test-reports/does-not-exist", headers=H("auditor")).status_code == 404
    assert client.get(f"{BASE}/test-reports/does-not-exist/coverage", headers=H("auditor")).status_code == 404


def test_report_file_names_are_labels_only(client):  # noqa: F811
    rid = completed_run(client)
    res = upload(client, rid, files=[("junit", ("../../etc/passwd", junit(False), "text/xml"))])
    assert res.status_code == 201 and res.json()["files"][0]["name"] == "passwd"


def test_migration_061_is_chained_idempotent_and_matches_runtime_schema(tmp_path):
    sa = pytest.importorskip("sqlalchemy")
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    from siorf.platform_audit.service import DDL

    path = Path(__file__).resolve().parents[2] / "alembic/versions/061_add_platform_audit_test_reports.py"
    spec = importlib.util.spec_from_file_location("mig061", path)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    assert (mig.revision, mig.down_revision) == ("061", "060")
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    with engine.begin() as conn, Operations.context(MigrationContext.configure(conn)):
        mig.upgrade()
        mig.upgrade()
        migrated = {c["name"] for c in sa.inspect(conn).get_columns("pa_test_reports")}
        mig.downgrade()
        assert "pa_test_reports" not in sa.inspect(conn).get_table_names()
        conn.exec_driver_sql(next(s for s in DDL if "pa_test_reports (" in s))     # runtime schema first, then Alembic
        assert {c["name"] for c in sa.inspect(conn).get_columns("pa_test_reports")} == migrated
        mig.upgrade()
        assert {i["name"] for i in sa.inspect(conn).get_indexes("pa_test_reports")} == {n for n, _ in mig.INDEXES}
