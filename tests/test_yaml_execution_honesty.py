"""Shipped YAML corpus must load, run only safe verifiable checks, and report truthfully."""

import asyncio
import html
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

from aiohttp import web

from siorf.controller.orchestrator import Orchestrator
from siorf.core.models import Endpoint
from siorf.yaml_interpreter.loader import TestLoader
from siorf.yaml_interpreter.test_runner import TestRunner

CORPUS = Path(__file__).resolve().parent.parent / "siorf" / "tests_yaml" / "tests"
# 127.0.0.2/3: loopback, but not rewritten to host.docker.internal by HTTPClient.
HOST, OTHER = "127.0.0.2", "127.0.0.3"


@asynccontextmanager
async def stub():
    hits = []

    async def handle(request):
        q = request.query.get("q", "")
        if request.method == "POST":
            q = (await request.post()).get("q", "")
        hits.append((request.host.split(":")[0], request.method, request.path, q))
        path = request.path
        if path == "/raw":
            return web.Response(text=f"<p>{q}</p>", content_type="text/html")
        if path == "/escaped":
            return web.Response(text=f"<p>{html.escape(q)}</p>", content_type="text/html")
        if path == "/json":
            return web.json_response({"echo": q})
        if path == "/sqli":
            if "'" in q:
                return web.Response(status=500, text="You have an error in your SQL syntax near ''")
            return web.Response(text="ok")
        if path == "/always-error":
            return web.Response(text="docs: you have an error in your sql syntax; uid=0(root) gid=0(root)")
        if path == "/reject":
            if q != "siorfbaseline":
                return web.Response(status=400, text="<html>" + "bad request " * 200 + "</html>", content_type="text/html")
            return web.Response(text="ok")
        if path == "/redirect":
            port = request.url.port
            raise web.HTTPFound(f"http://{OTHER}:{port}/raw?q=x")
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    first = web.TCPSite(runner, HOST, 0)
    await first.start()
    port = first._server.sockets[0].getsockname()[1]
    await web.TCPSite(runner, OTHER, port).start()
    try:
        yield f"http://{HOST}:{port}", f"http://{OTHER}:{port}", hits
    finally:
        await runner.cleanup()


def run_all(paths_and_endpoints):
    async def main():
        loader = TestLoader(tests_dir=str(CORPUS))
        selected, report = loader.executable_tests()
        out = {}
        async with stub() as (base, other, hits):
            runner = TestRunner(config={"allowed_hosts": [base], "http": {"max_retries": 0}})
            try:
                for path, method in paths_and_endpoints:
                    url = path.replace("OTHER", other) if path.startswith("OTHER") else base + path
                    findings, sent = [], 0
                    for test_file in selected:
                        result = await runner.run_test(
                            str(test_file), target_endpoint=url,
                            discovered_endpoints=[Endpoint(url=url, method=method, parameters=["q"])],
                        )
                        findings += result["findings"]
                        sent += result["requests_sent"]
                    out[(path, method)] = (findings, sent)
            finally:
                await runner.close()
            return out, list(hits), report

    return asyncio.run(main())


def test_whole_corpus_loads_and_counts_add_up():
    selected, report = TestLoader(tests_dir=str(CORPUS)).executable_tests()
    assert report["discovered"] >= 1302
    assert report["load_failed"] == 0, report["load_errors"]
    assert report["loaded"] == report["discovered"]
    assert report["unique_executable"] == len(selected) > 0
    assert report["unique_executable"] < 70
    assert (
        report["unique_executable"] + report["duplicates"] + report["not_executable"] == report["loaded"]
    )


def test_load_failure_is_reported():
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "broken.yaml").write_text("test: [unclosed\n  : :", encoding="utf-8")
        selected, report = TestLoader(tests_dir=tmp).executable_tests()
        assert not [p for p in selected if p.name == "broken.yaml"]
        assert report["load_failed"] == 1
        assert "broken.yaml" in report["load_errors"][0]["file"]


def test_unreadable_target_filter_matches_nothing():
    orchestrator = Orchestrator.__new__(Orchestrator)
    orchestrator._yaml_target_cache = {}
    from siorf.utils.logger import Logger

    orchestrator.logger = Logger.get_logger("t")
    with tempfile.TemporaryDirectory() as tmp:
        broken = Path(tmp) / "broken.yaml"
        broken.write_text("test: [unclosed\n  : :", encoding="utf-8")
        assert orchestrator._test_matches_endpoint_file(broken, Endpoint(url="http://x/a")) is False


def test_findings_need_proof_and_requests_stay_safe():
    cases = [
        ("/raw", "GET"), ("/sqli", "GET"), ("/escaped", "GET"), ("/json", "GET"),
        ("/always-error", "GET"), ("/reject", "GET"), ("/redirect", "GET"),
        ("/api/delete", "GET"), ("/raw", "DELETE"), ("/raw", "PUT"), ("OTHER/raw", "GET"),
    ]
    out, hits, _ = run_all(cases)
    found = {key: sorted({f.vulnerability for f in value[0]}) for key, value in out.items()}
    assert found[("/raw", "GET")] == ["xss"]
    assert found[("/sqli", "GET")] == ["sqli"]
    for clean in ("/escaped", "/json", "/always-error", "/reject", "/redirect"):
        assert found[(clean, "GET")] == [], clean
        assert out[(clean, "GET")][1] > 0
    for blocked in (("/api/delete", "GET"), ("/raw", "DELETE"), ("/raw", "PUT"), ("OTHER/raw", "GET")):
        assert out[blocked][1] == 0, blocked
    assert {host for host, *_ in hits} == {HOST}
    assert {method for _, method, *_ in hits} == {"GET"}
    assert not any(path == "/api/delete" for _, _, path, _ in hits)


def test_matcher_template_without_matchers_never_runs_and_with_matchers_is_guarded():
    template = """
test: {id: t1, name: t1, description: d, family: cve-verification}
target: {endpoint: "*", method: [GET], parameters: []}
http: {path: PATH, method: GET}
reporting: {severity: critical}
"""
    matchers = "matchers:\n  - {type: regex, pattern: ok}\n"

    async def main():
        async with stub() as (base, other, hits):
            runner = TestRunner(config={"allowed_hosts": [base], "http": {"max_retries": 0}})
            results = []
            with tempfile.TemporaryDirectory() as tmp:
                for index, (path, extra) in enumerate(
                    [("/", ""), ("/", matchers), (f"{other}/", matchers)]
                ):
                    file = Path(tmp) / f"{index}.yaml"
                    file.write_text(template.replace("PATH", path) + extra, encoding="utf-8")
                    results.append(await runner.run_test(
                        str(file), target_endpoint=base + "/",
                        discovered_endpoints=[Endpoint(url=base + "/", method="GET")],
                    ))
            await runner.close()
            return results, list(hits)

    (none, matched, off_target), hits = asyncio.run(main())
    assert none["requests_sent"] == 0 and none["findings"] == []
    assert matched["findings"] and matched["findings"][0].severity == "info", (matched["errors"], matched["blocked"], matched.get("skipped"))
    assert off_target["requests_sent"] == 0 and off_target["findings"] == []
    assert {host for host, *_ in hits} == {HOST}
