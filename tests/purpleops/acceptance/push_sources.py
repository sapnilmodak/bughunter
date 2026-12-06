"""Real senders against the real ingestion route: an OpenTelemetry Collector (OTLP in, OTLP/JSON with gzip out) and the util-linux `logger` command through the platform's syslog forwarder (UDP and TCP,
signed). Runs the platform's ingest router on SQLite in this container.

  python push_sources.py <shared dir>     writes otel.yaml there, waits for a collector at http://ei-otel:4318, prints PUSH SOURCES OK"""
import asyncio
import json
import os
import shutil
import sys
import time

import aiohttp
import uvicorn
from fastapi import FastAPI

from siorf.api.dependencies import get_database
from siorf.api.routers import purple_ops as po
from siorf.campaigns.governance import Actor
from siorf.purpleops.telemetry.syslog_forwarder import Forwarder, serve
from siorf.storage.database import Database

ADMIN = Actor("root", True, frozenset({"system:admin"}))


async def main(shared: str) -> None:
    db = Database("/tmp/push.db")
    await db.connect()
    app = FastAPI()
    app.include_router(po.ingest)

    async def fake_db():
        return db
    app.dependency_overrides[get_database] = fake_db
    p = await po.platform(db)
    otel = await p.telemetry.create_source("w1", ADMIN, "otel", "otlp")
    syslog = await p.telemetry.create_source("w1", ADMIN, "syslog", "syslog", require_signature=True)
    server = uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=8000, log_level="warning"))
    web = asyncio.create_task(server.serve())
    with open(os.path.join(shared, "otel.yaml.tmp"), "w") as f:
        f.write(f"""receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
processors:
  batch:
    timeout: 1s
exporters:
  otlphttp:
    logs_endpoint: http://ei-sink:8000/api/v1/purple-ingest/{otel['source_id']}
    encoding: json
    headers:
      X-Ingest-Token: {otel['token']}
service:
  telemetry:
    logs:
      level: info
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp]
""")
    os.replace(os.path.join(shared, "otel.yaml.tmp"), os.path.join(shared, "otel.yaml"))

    # ---- syslog: the real `logger` command -> forwarder -> signed, gzipped HTTP
    stop = asyncio.Event()
    fwd = Forwarder("http://127.0.0.1:8000/api/v1/purple-ingest/" + syslog["source_id"], syslog["token"], syslog["signing_secret"], interval=0.5)
    forwarding = asyncio.create_task(serve(fwd, "127.0.0.1", 5514, stop))
    await asyncio.sleep(1.0)
    logger = shutil.which("logger")
    assert logger, "util-linux logger is required"
    for args in (["--udp", "--rfc5424"], ["--udp", "--rfc3164"], ["--tcp", "--rfc5424"], ["--tcp", "--rfc5424", "--octet-count"]):
        proc = await asyncio.create_subprocess_exec(logger, "-n", "127.0.0.1", "-P", "5514", *args, "-p", "auth.warning", "-t", "sshd", f"Failed password for invalid user tester from 192.0.2.7 port 22 ssh2 {'-'.join(args)}")
        assert await proc.wait() == 0
    for _ in range(40):
        await asyncio.sleep(0.5)
        got = await p.telemetry.search("w1", {"source_id": syslog["source_id"]})
        if got["total"] >= 4:
            break
    assert got["total"] == 4, (got["total"], fwd.sent, fwd.failed, await p.telemetry.dead_letters("w1"))
    assert all(e["user_name"] == "tester" and e["src_ip"] == "192.0.2.7" and e["category"] == "authentication" and e["outcome"] == "failure" for e in got["items"]), got["items"]
    stop.set()
    await asyncio.wait_for(forwarding, 20)
    print(f"syslog: 4 messages via logger (RFC 5424 and 3164, UDP and TCP) stored; forwarder sent={fwd.sent} failed={fwd.failed}")

    # ---- OpenTelemetry: OTLP -> collector -> our endpoint
    now = int(time.time() * 1e9)
    payload = {"resourceLogs": [{"resource": {"attributes": [{"key": "host.name", "value": {"stringValue": "otel-host"}}, {"key": "service.name", "value": {"stringValue": "shop"}}]},
                                 "scopeLogs": [{"logRecords": [{"timeUnixNano": str(now + i), "severityText": "WARN", "body": {"stringValue": f"denied request {i}"},
                                                                "attributes": [{"key": "event.outcome", "value": {"stringValue": "failure"}}, {"key": "user.name", "value": {"stringValue": "u1"}}, {"key": "api_key", "value": {"stringValue": "SECRET-VALUE"}}]} for i in range(3)]}]}]}
    async with aiohttp.ClientSession() as s:
        for _ in range(60):
            try:
                async with s.post("http://ei-otel:4318/v1/logs", json=payload) as r:
                    if r.status == 200:
                        break
            except aiohttp.ClientError:
                pass
            await asyncio.sleep(1)
        else:
            raise AssertionError("the collector did not accept the logs")
    for _ in range(60):
        await asyncio.sleep(0.5)
        got = await p.telemetry.search("w1", {"source_id": otel["source_id"]})
        if got["total"] >= 3:
            break
    assert got["total"] == 3, (got["total"], await p.telemetry.dead_letters("w1"))
    one = await p.telemetry.get_event("w1", got["items"][0]["event_id"])
    assert one["host"] == "otel-host" and one["outcome"] == "failure" and one["severity"] == "medium" and "SECRET-VALUE" not in json.dumps(one), one
    await asyncio.sleep(4)                                   # a collector that disliked the response would retry: nothing may be duplicated or rejected
    row = await p.telemetry.get_source("w1", otel["source_id"])
    print(f"opentelemetry: 3 records through the collector stored; accepted={row['accepted']} duplicates={row['duplicates']} rejected={row['rejected']}")
    assert row["rejected"] == 0
    server.should_exit = True
    await web
    await db.close()
    print("PUSH SOURCES OK")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
