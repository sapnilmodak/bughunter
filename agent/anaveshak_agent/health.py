"""Real health collection from the host (no fabricated numbers): CPU (sampled from /proc/stat), memory, disk of the agent's state directory, host and agent uptime, certificate validity, policy
state, and the agent's own diagnostic subsystem health. Values are flat numbers/short strings so they fit the 4B heartbeat contract (resource_summary: <= 20 scalars). Nothing personal is
collected: no user names, no process lists, no file names."""
from __future__ import annotations

import os
import shutil
import time
from typing import Any, Dict, Optional


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r") as f:
            return f.read()
    except OSError:
        return None


def cpu_percent(interval: float = 0.2) -> Optional[float]:
    def snap():
        t = _read("/proc/stat")
        if not t:
            return None
        v = [int(x) for x in t.splitlines()[0].split()[1:8]]
        return sum(v), v[3] + v[4]          # total, idle+iowait
    a = snap()
    if a is None:
        try:
            return round(min(100.0, os.getloadavg()[0] / (os.cpu_count() or 1) * 100), 1)
        except (OSError, AttributeError):
            return None
    time.sleep(interval)
    b = snap()
    dt_, di = b[0] - a[0], b[1] - a[1]
    return round(100.0 * (dt_ - di) / dt_, 1) if dt_ > 0 else 0.0


def memory_percent() -> Optional[float]:
    t = _read("/proc/meminfo")
    if not t:
        return None
    m = {l.split(":")[0]: int(l.split()[1]) for l in t.splitlines() if ":" in l and len(l.split()) > 1}
    total, avail = m.get("MemTotal"), m.get("MemAvailable")
    return round(100.0 * (total - avail) / total, 1) if total and avail is not None else None


def host_uptime() -> Optional[float]:
    t = _read("/proc/uptime")
    return round(float(t.split()[0])) if t else None


class HealthCollector:
    def __init__(self, state_dir: str, started_at: float, clock=time.time):
        self.state_dir, self.started_at, self.clock = state_dir, started_at, clock

    def collect(self, *, cert_days: Optional[float], policy: Dict[str, Any], release: str, offline_seconds: float, diag_failures: int, diag_ok: bool, connection: str) -> Dict[str, Any]:
        res: Dict[str, Any] = {}
        for k, v in (("cpu_pct", cpu_percent()), ("mem_pct", memory_percent()), ("host_uptime_s", host_uptime())):
            if v is not None:
                res[k] = v
        try:
            u = shutil.disk_usage(self.state_dir)
            res["disk_pct"] = round(100.0 * u.used / u.total, 1)
        except OSError:
            pass
        res["agent_uptime_s"] = round(self.clock() - self.started_at)
        if cert_days is not None:
            res["cert_days_left"] = round(cert_days, 1)
        res["policy_state"] = policy.get("state", "none")
        if policy.get("version") is not None:
            res["policy_version"] = policy["version"]
            res["policy_hours_left"] = round(max(0, policy.get("seconds_left", 0)) / 3600, 1)
        res["release"] = release[:20]
        if offline_seconds:
            res["offline_s"] = round(offline_seconds)
        res["diag_failures"] = diag_failures
        res["diag_ok"] = 1 if diag_ok else 0
        status = "healthy"
        reasons = []
        if res.get("cpu_pct", 0) > 90 or res.get("mem_pct", 0) > 90 or res.get("disk_pct", 0) > 95:
            status = "degraded"; reasons.append("resource pressure")
        if policy.get("state") in ("expired",):
            status = "degraded"; reasons.append("policy expired")
        if cert_days is not None and cert_days < 7:
            status = "degraded"; reasons.append("certificate expires soon")
        if not diag_ok:
            status = "degraded"; reasons.append("diagnostic subsystem failing")
        if cert_days is not None and cert_days <= 0:
            status = "unhealthy"; reasons.append("certificate expired")
        return {"health_status": status, "reasons": reasons, "resource_summary": res}
