"""Runner-side PoC job: run one third-party script against its authorised target.

The container has no route to the outside; ``SIORF_POC_PROXY`` (the egress proxy) is
the only way out and it admits only the target named in the job.
"""

from __future__ import annotations

import os
import time
from typing import Any, Dict, Tuple

INTERPRETERS = {"python": ("python3", ".py"), "ruby": ("ruby", ".rb"), "bash": ("bash", ".sh"),
                "perl": ("perl", ".pl"), "php": ("php", ".php")}
MAX_OUTPUT_BYTES = 1024 * 1024


def handle(spec: Dict[str, Any], context) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    language = str(spec.get("language"))
    if language not in INTERPRETERS:
        return {"status": "error", "reason": f"unsupported script language {language!r}"}, {}
    interpreter, suffix = INTERPRETERS[language]
    run_dir = context.work / "poc"
    run_dir.mkdir(parents=True, exist_ok=True)
    script = run_dir / f"exploit{suffix}"
    script.write_bytes((context.job_dir / "script").read_bytes())
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(run_dir), "TMPDIR": str(run_dir)}
    proxy = os.environ.get("SIORF_POC_PROXY", "")
    if proxy:
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env[name] = proxy
    started = time.monotonic()
    code, out, err = context.run([interpreter, str(script), str(spec.get("target_url"))], env, run_dir,
                                 max_output=MAX_OUTPUT_BYTES, keep_head=True)
    meta = {"status": "completed", "exit_code": code, "timed_out": code is None,
            "duration_ms": int((time.monotonic() - started) * 1000)}
    files = {"stdout": out.encode("utf-8", errors="replace")[:MAX_OUTPUT_BYTES],
             "stderr": err.encode("utf-8", errors="replace")[:MAX_OUTPUT_BYTES]}
    if code is None:
        files["stderr"] = b"PoC execution timed out"
    return meta, files
