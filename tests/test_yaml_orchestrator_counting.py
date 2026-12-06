"""The attack phase runs distinct YAML checks for real and counts only those that ran."""

import asyncio
from types import SimpleNamespace

from aiohttp import web

from siorf.controller.orchestrator import Orchestrator
from siorf.core.models import Endpoint


def test_attack_phase_reports_executed_yaml_tests(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_TYPE", "sqlite")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "t.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)

    async def handle(request):
        q = request.query.get("q", "")
        return web.Response(text=f"<p>{q}</p>", content_type="text/html")

    async def main():
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", handle)
        server = web.AppRunner(app)
        await server.setup()
        site = web.TCPSite(server, "127.0.0.2", 0)
        await site.start()
        base = f"http://127.0.0.2:{site._server.sockets[0].getsockname()[1]}"
        orch = Orchestrator({"storage": {"database_path": str(tmp_path / "t.db")}, "http": {"max_retries": 0}})
        try:
            job = await orch.create_scan_job(base, config={
                "exploitdb_enrichment": False,
                "attack": {"yaml_test_timeout_seconds": 30, "continuous_queue_enabled": False},
            })
            surface = SimpleNamespace(endpoints=[Endpoint(url=f"{base}/page?q=1", method="GET", parameters=["q"])])
            results = await orch._run_attacks(
                job, SimpleNamespace(session_id=None), {"surface_model": surface}
            )
            return job.stats["yaml_tests"], results
        finally:
            await orch.storage.close()
            await server.cleanup()

    report, results = asyncio.run(main())
    assert report["discovered"] >= 1302 and report["load_failed"] == 0
    assert 0 < report["executed"] <= report["unique_executable"]
    # POST-only checks are not selected for a GET endpoint.
    assert 0 < report["executed"] + report["skipped"] <= report["unique_executable"], report
    assert report["errored"] == 0 and report["requests_sent"] > 0, report
    yaml_hits = [
        r for e in results["endpoints"] for r in e["responses"] if r["type"] == "yaml_test"
    ]
    assert {f.vulnerability for r in yaml_hits for f in r["findings"]} == {"xss"}
