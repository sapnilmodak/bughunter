"""Mutation corpus workbench: engine bounds, per-user persistence and the API.

SQLite always runs. Set SIORF_TEST_PG_URL to a disposable PostgreSQL database to run there too.
"""

import base64
import io
import json
import os
import zipfile

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.dependencies import get_database
from siorf.api.routers import mutation_corpus
from siorf.api.services import mutation_corpus_service as corpus_service
from siorf.attack_engine.advanced_fuzzer import OPERATORS, AdvancedFuzzer
from siorf.core import limitless_engine
from siorf.core.limitless_engine import MutationSession

BACKENDS = ["sqlite"] + (["postgresql"] if os.getenv("SIORF_TEST_PG_URL") else [])
BASE = "/api/v1/mutation-corpus"


# ---------------------------------------------------------------- session
def test_session_limits_cannot_exceed_hard_caps():
    session = MutationSession(max_unique=10**9, max_attempts=10**9, max_seconds=10**9, max_item_bytes=10**9,
                              max_total_bytes=10**12, dedupe_window=10**9)
    assert session.max_unique == limitless_engine.HARD_MAX_UNIQUE
    assert session.max_attempts == limitless_engine.HARD_MAX_ATTEMPTS
    assert session.max_seconds == limitless_engine.HARD_MAX_SECONDS
    assert session.max_item_bytes == limitless_engine.HARD_MAX_ITEM_BYTES
    assert MutationSession().max_unique == limitless_engine.HARD_MAX_UNIQUE  # no "unlimited" default
    with pytest.raises(ValueError):
        MutationSession(max_unique=0)


def test_dedupe_evicts_oldest_first():
    session = MutationSession(dedupe_window=3)
    for item in (b"a", b"b", b"c", b"d"):
        assert session.offer(item) == "accepted"
    assert session.evicted == 1
    assert not session.is_known(session.digest(b"a"))
    for item in (b"b", b"c", b"d"):
        assert session.offer(item) == "duplicate"


def test_session_stops_at_each_bound():
    endless = iter(lambda: b"same", None)
    session = MutationSession(max_attempts=25)
    assert session.run(endless) == [b"same"]
    assert (session.stop_reason, session.attempts, session.duplicates) == ("max_attempts", 25, 24)

    session = MutationSession(max_total_bytes=5)
    assert session.run([b"abc", b"def"]) == [b"abc"]
    assert session.stop_reason == "max_total_bytes"

    session = MutationSession(max_item_bytes=2)
    assert session.run([b"", b"abc", b"ab"]) == [b"ab"]
    assert (session.oversize, session.stop_reason) == (2, "exhausted")


def test_generation_rate_is_accepted_per_second():
    ticks = iter([0.0, 0.5, 1.0, 2.0, 2.0])
    session = MutationSession(max_seconds=5, clock=lambda: next(ticks))
    session.run([b"a", b"a", b"b"])
    assert session.generation_rate() == pytest.approx(1.0)  # 2 accepted in 2 s; the duplicate is not counted
    assert MutationSession().generation_rate() is None


def test_session_time_bound():
    now = [0.0]

    def clock():
        now[0] += 1.0
        return now[0]

    session = MutationSession(max_seconds=3, clock=clock)
    session.run(bytes([i]) for i in range(100))
    assert session.stop_reason == "max_seconds" and session.accepted < 10


# ---------------------------------------------------------------- engine
@pytest.mark.parametrize("operator", OPERATORS)
def test_every_operator_produces_bounded_new_inputs(operator):
    seeds = [b"id=100&name=abc", b"\x00\x01\x02\x03binary"]
    session = MutationSession(max_unique=40, max_attempts=2000)
    produced = AdvancedFuzzer(seeds, operators=[operator], rng_seed=7).generate(session)
    assert produced
    data = [item[0] for item in produced]
    assert len(set(data)) == len(data)
    assert not set(data) & set(seeds)
    assert all(0 < len(d) <= limitless_engine.HARD_MAX_ITEM_BYTES for d in data)
    assert {item[1] for item in produced} == {operator}


def test_generation_is_reproducible_and_handles_tiny_seeds():
    def run(rng_seed):
        return AdvancedFuzzer([b"1", b"x" * 4096], rng_seed=rng_seed).generate(MutationSession(max_unique=300))

    assert run(3) == run(3)
    assert run(3) != run(4)


def test_engine_validation():
    with pytest.raises(ValueError):
        AdvancedFuzzer([b""])
    with pytest.raises(ValueError):
        AdvancedFuzzer([b"a"], operators=["nope"])
    assert not hasattr(AdvancedFuzzer, "minimize_crash")


# ---------------------------------------------------------------- API
def user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role,
            "permissions": [p.value for p in get_permissions_for_role(role)]}


ALICE, BOB, ROOT, VIEWER = user("mc-alice"), user("mc-bob"), user("mc-root", "admin"), user("mc-view", "viewer")


@pytest_asyncio.fixture(params=BACKENDS)
async def api(request, tmp_path):
    if request.param == "sqlite":
        from siorf.storage.database import Database

        database = Database(db_path=str(tmp_path / "mc.db"))
    else:
        from siorf.storage.postgres import PostgreSQLDatabase

        database = PostgreSQLDatabase(os.environ["SIORF_TEST_PG_URL"], min_pool_size=1, max_pool_size=4)
    await database.connect()
    for table in ("mutation_corpora", "mutation_items", "mutation_runs"):
        await database.execute(f"DROP TABLE IF EXISTS {table}")
    mutation_corpus._services.clear()
    current = {"user": ALICE}
    app = FastAPI()
    app.include_router(mutation_corpus.router)
    app.dependency_overrides[get_current_user_dependency] = lambda: current["user"]
    app.dependency_overrides[get_database] = lambda: database
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        client.current = current
        yield client
    await database.close()


async def new_corpus(api, seeds=("GET /item?id=10",), name="c"):
    corpus_id = (await api.post(f"{BASE}/corpora", json={"name": name})).json()["corpus_id"]
    if seeds:
        r = await api.post(f"{BASE}/corpora/{corpus_id}/seeds", json={"seeds": [{"data": s} for s in seeds]})
        assert r.status_code == 200, r.text
    return corpus_id


@pytest.mark.asyncio
async def test_full_workflow(api):
    corpus_id = await new_corpus(api, seeds=("alpha=1", "beta=2", "alpha=1"))
    r = await api.post(f"{BASE}/corpora/{corpus_id}/seeds", json={"seeds": [
        {"data": base64.b64encode(b"\xff\x00\x10").decode(), "encoding": "base64"}, {"data": "beta=2"}]})
    assert r.json() == {"added": 1, "promoted": 0, "duplicates": 1}

    r = await api.post(f"{BASE}/corpora/{corpus_id}/generate", json={"count": 120, "rng_seed": 5,
                                                                    "dictionary": [{"data": "ZZTOKEN"}]})
    body = r.json()
    assert r.status_code == 200, r.text
    assert body["stored"] == 120 and body["stats"]["stop_reason"] == "max_unique"

    again = (await api.post(f"{BASE}/corpora/{corpus_id}/generate", json={"count": 120, "rng_seed": 5})).json()
    detail = (await api.get(f"{BASE}/corpora/{corpus_id}")).json()
    assert detail["seeds"] == 3
    assert detail["mutations"] == 120 + again["stored"]  # nothing stored twice
    assert len(detail["runs"]) == 2

    page = (await api.get(f"{BASE}/corpora/{corpus_id}/items", params={"kind": "mutation", "limit": 200})).json()
    assert page["total"] == detail["mutations"]
    assert len({i["sha256"] for i in page["items"]}) == len(page["items"])

    promoted = page["items"][0]
    r = await api.post(f"{BASE}/corpora/{corpus_id}/seeds",
                       json={"seeds": [{"data": promoted["data_base64"], "encoding": "base64"}]})
    assert r.json()["promoted"] == 1

    r = await api.get(f"{BASE}/corpora/{corpus_id}/export", params={"format": "jsonl"})
    lines = [json.loads(line) for line in r.text.splitlines()]
    assert r.status_code == 200 and len(lines) == detail["seeds"] + detail["mutations"]
    assert "attachment" in r.headers["content-disposition"]

    r = await api.get(f"{BASE}/corpora/{corpus_id}/export", params={"format": "zip"})
    archive = zipfile.ZipFile(io.BytesIO(r.content))
    names = [n for n in archive.namelist() if n != "manifest.json"]
    assert len(names) == len(lines)
    for name in names:
        folder, digest = name.split("/")
        assert folder in ("seeds", "mutations")
        assert MutationSession.digest(archive.read(name)) == digest

    assert (await api.delete(f"{BASE}/corpora/{corpus_id}/items/{promoted['item_id']}")).status_code == 200
    r = await api.delete(f"{BASE}/corpora/{corpus_id}/mutations")
    assert r.json()["deleted"] == detail["mutations"] - 1
    assert (await api.delete(f"{BASE}/corpora/{corpus_id}")).status_code == 200
    assert (await api.get(f"{BASE}/corpora")).json()["items"] == []


@pytest.mark.asyncio
async def test_other_users_and_admins_cannot_reach_a_corpus(api):
    corpus_id = await new_corpus(api)
    item = (await api.get(f"{BASE}/corpora/{corpus_id}/items")).json()["items"][0]
    for other in (BOB, ROOT):
        api.current["user"] = other
        assert (await api.get(f"{BASE}/corpora")).json()["items"] == []
        calls = [
            api.get(f"{BASE}/corpora/{corpus_id}"),
            api.get(f"{BASE}/corpora/{corpus_id}/items"),
            api.get(f"{BASE}/corpora/{corpus_id}/export"),
            api.post(f"{BASE}/corpora/{corpus_id}/seeds", json={"seeds": [{"data": "x"}]}),
            api.post(f"{BASE}/corpora/{corpus_id}/generate", json={"count": 1}),
            api.delete(f"{BASE}/corpora/{corpus_id}/items/{item['item_id']}"),
            api.delete(f"{BASE}/corpora/{corpus_id}/mutations"),
            api.delete(f"{BASE}/corpora/{corpus_id}"),
        ]
        for call in calls:
            assert (await call).status_code == 404
    api.current["user"] = ALICE
    assert (await api.get(f"{BASE}/corpora/{corpus_id}")).json()["seeds"] == 1


@pytest.mark.asyncio
async def test_permissions_and_validation(api, monkeypatch):
    api.current["user"] = VIEWER
    assert (await api.get(f"{BASE}/corpora")).status_code == 403
    assert (await api.post(f"{BASE}/corpora", json={"name": "x"})).status_code == 403
    api.current["user"] = ALICE
    corpus_id = await new_corpus(api, seeds=())
    url = f"{BASE}/corpora/{corpus_id}"
    assert (await api.post(f"{url}/generate", json={"count": 5})).status_code == 409  # no seeds
    assert (await api.get(f"{url}/export")).status_code == 409
    for bad in ({"seeds": []}, {"seeds": [{"data": "***", "encoding": "base64"}]},
                {"seeds": [{"data": "a" * 4097}]}, {"seeds": [{"data": "a"}] * 101}):
        assert (await api.post(f"{url}/seeds", json=bad)).status_code == 422
    await api.post(f"{url}/seeds", json={"seeds": [{"data": "a=1"}]})
    for bad in ({"count": 0}, {"count": limitless_engine.HARD_MAX_UNIQUE + 1}, {"operators": ["shell"]},
                {"dictionary": [{"data": "a" * 129}]}, {"rng_seed": -1}):
        assert (await api.post(f"{url}/generate", json=bad)).status_code == 422, bad

    monkeypatch.setattr(corpus_service, "MAX_ITEMS_PER_CORPUS", 4)
    assert (await api.post(f"{url}/generate", json={"count": 50})).json()["stored"] == 3
    assert (await api.post(f"{url}/generate", json={"count": 1})).status_code == 409
    assert (await api.post(f"{url}/seeds", json={"seeds": [{"data": "more"}]})).status_code == 409

    monkeypatch.setattr(corpus_service, "MAX_CORPORA_PER_USER", 1)
    assert (await api.post(f"{BASE}/corpora", json={"name": "second"})).status_code == 409


@pytest.mark.asyncio
async def test_byte_quota_spans_corpora(api, monkeypatch):
    monkeypatch.setattr(corpus_service, "MAX_BYTES_PER_USER", 10)
    first = await new_corpus(api, seeds=("12345678",))
    second = await new_corpus(api, seeds=(), name="other")
    r = await api.post(f"{BASE}/corpora/{second}/seeds", json={"seeds": [{"data": "abc"}]})
    assert r.status_code == 409
    assert (await api.get(f"{BASE}/corpora/{first}")).json()["bytes"] == 8
