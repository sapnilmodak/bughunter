#!/usr/bin/env python3
"""4D sandbox entrypoint (runs as the container's ENTRYPOINT - see docker/purple-execution-sandbox/Dockerfile and siorf/purpleops/execution/engine.py for the `docker run`
hardening this process is launched under: no new privileges, all capabilities dropped, read-only root filesystem, resource/PID limits, a non-root user).

Reads one job spec from /job/input.json (mounted read-only), runs exactly ONE reviewed platform adapter from `siorf.validation.adapters` against it - the SAME adapter
code Phase 4C already runs in-process - and writes one result to /work/output.json (mounted read-write). Nothing else in this container is reachable from outside it,
and this process reaches nothing outside the job's own `allowed_targets`: the adapter enforces that itself through `RunContext.guard()`, exactly as it does when it runs
in-process on the API host today. This script contains no logic of its own about what is "allowed" - it only wires a JSON job description to the adapter contract."""
from __future__ import annotations

import asyncio
import dataclasses
import json
import sys
import time

from siorf.validation.adapters import Limits, PolicyViolation, RunContext, get_adapter

JOB_PATH = "/job/input.json"
OUT_PATH = "/work/output.json"


def main() -> int:
    started = time.time()
    try:
        with open(JOB_PATH, "r", encoding="utf-8") as fh:
            job = json.load(fh)
        adapter = get_adapter(job["adapter_id"])
        limits = Limits(int(job["limits"]["timeout_seconds"]), int(job["limits"]["max_requests"]), int(job["limits"]["max_output_bytes"]))
        ctx = RunContext(asset=job.get("asset"), input=job["input"], config=job["config"], allowed_targets=[tuple(t) for t in job["allowed_targets"]], limits=limits, cadata=job.get("cadata"))
        output = asyncio.run(asyncio.wait_for(adapter.run(ctx), timeout=limits.timeout_seconds))
        body = {"ok": True, "output": dataclasses.asdict(output), "error": None}
    except asyncio.TimeoutError:
        body = {"ok": False, "output": None, "error": "timeout"}
    except PolicyViolation as exc:
        body = {"ok": False, "output": None, "error": f"policy_violation: {exc}"}
    except Exception as exc:  # noqa: BLE001 - only the exception TYPE leaves the container; the message may carry target data
        body = {"ok": False, "output": None, "error": type(exc).__name__}
    body["duration_ms"] = int((time.time() - started) * 1000)
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(body, fh, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main())
