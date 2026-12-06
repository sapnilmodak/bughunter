"""
Sandboxed dynamic testing of Linux ELF binaries.

The program is run for real - loaded by the kernel's ELF loader with its own
libraries - inside a locked-down container, and fed inputs:

1. Fuzz:   AFL++ in QEMU mode (no recompilation needed) mutates *inputs*
           delivered on stdin or as a file argument, for a bounded time.
2. Replay: every saved crashing input is replayed twice under gdb in a fresh
           container; only identical (signal, stack) replays are confirmed.

Container hardening (every run): no network, read-only root filesystem,
all capabilities dropped (SYS_PTRACE added only for the gdb replay), no new
privileges, CPU / memory / PID / tmpfs limits, wall-clock timeout, and the
target mounted read-only. Uploaded code never runs on the API host.

Requires a Docker daemon and the sandbox image built from
docker/binary-sandbox/Dockerfile (see `sandbox_status()`).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from siorf.binary_analysis.sandbox.crash_triage import crash_finding, dedupe, parse_gdb_output
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

DEFAULT_IMAGE = "siorf/binary-sandbox:1"
DEFAULT_SEEDS = [b"", b"A" * 8, b"0\n", b"{}\n", b"\x00\x01\x02\x03", b"-h\n"]
SUPPORTED_MACHINES = {"EM_X86_64"}
_JOB_SLOTS = threading.BoundedSemaphore(int(os.getenv("SIORF_SANDBOX_MAX_JOBS", "1")))


def _cfg(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    c = dict(config or {})
    return {
        "image": c.get("image") or os.getenv("SIORF_SANDBOX_IMAGE", DEFAULT_IMAGE),
        "docker": c.get("docker") or shutil.which("docker") or "docker",
        # Directory the API process writes job files into, and the same
        # directory as the Docker daemon sees it (differs when the API itself
        # runs in a container with the host docker socket mounted).
        "work_root": c.get("work_root") or os.getenv("SIORF_SANDBOX_WORK_ROOT") or tempfile.gettempdir(),
        "host_work_root": c.get("host_work_root") or os.getenv("SIORF_SANDBOX_HOST_WORK_ROOT") or "",
        "memory": c.get("memory", "1g"),
        "cpus": str(c.get("cpus", "1")),
        "pids_limit": str(c.get("pids_limit", 256)),
        "exec_timeout_ms": int(c.get("exec_timeout_ms", 2000)),
        "max_crashes_replayed": int(c.get("max_crashes_replayed", 50)),
        "replay_timeout_s": int(c.get("replay_timeout_s", 30)),
    }


def sandbox_status(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cfg = _cfg(config)
    # .is_file(), not .exists(): when cfg["docker"] falls back to the bare
    # literal "docker" (no PATH match), Path("docker").exists() was true
    # inside this container's cwd (/app) because the repo's own
    # docker/binary-sandbox/ source directory is copied there - that
    # directory existing is unrelated to whether a docker CLI binary is
    # runnable, and let this check wrongly fall through to subprocess.run(),
    # which then failed with a raw FileNotFoundError instead of this
    # function's own clear "docker CLI not found" message.
    if not shutil.which(cfg["docker"]) and not Path(cfg["docker"]).is_file():
        return {"available": False, "reason": "docker CLI not found on the API host", "image": cfg["image"]}
    try:
        info = subprocess.run([cfg["docker"], "info", "--format", "{{.ServerVersion}}"],
                              capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "reason": f"docker not runnable: {exc}", "image": cfg["image"]}
    if info.returncode != 0:
        return {"available": False, "reason": f"docker daemon unavailable: {(info.stderr or info.stdout).strip()[:300]}",
                "image": cfg["image"]}
    img = subprocess.run([cfg["docker"], "image", "inspect", cfg["image"]], capture_output=True, text=True,
                         timeout=20, check=False)
    if img.returncode != 0:
        return {"available": False, "image": cfg["image"], "docker_version": info.stdout.strip(),
                "reason": f"sandbox image {cfg['image']} not built (docker build -t {cfg['image']} docker/binary-sandbox)"}
    return {"available": True, "image": cfg["image"], "docker_version": info.stdout.strip()}


def elf_support(binary_path: str) -> Dict[str, Any]:
    """Whether this file can be run in the sandbox (x86-64 Linux ELF executable)."""
    try:
        from elftools.elf.elffile import ELFFile

        with open(binary_path, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                return {"supported": False, "reason": "not an ELF file (only Linux ELF executables can be run)"}
            fh.seek(0)
            elf = ELFFile(fh)
            machine = elf.header["e_machine"]
            e_type = elf.header["e_type"]
    except Exception as exc:  # noqa: BLE001
        return {"supported": False, "reason": f"unreadable ELF: {exc}"}
    if machine not in SUPPORTED_MACHINES:
        return {"supported": False, "reason": f"architecture {machine} is not supported by the sandbox image"}
    if e_type not in ("ET_EXEC", "ET_DYN"):
        return {"supported": False, "reason": f"ELF type {e_type} is not runnable"}
    return {"supported": True, "machine": machine}


def docker_run_args(cfg: Dict[str, Any], *, job_host_dir: str, binary_name: str, ptrace: bool = False) -> List[str]:
    """Hardened `docker run` prefix shared by every sandbox step."""
    args = [
        cfg["docker"], "run", "--rm",
        "--network", "none",
        "--read-only",
        "--tmpfs", "/tmp:rw,exec,size=128m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--memory", cfg["memory"], "--memory-swap", cfg["memory"],
        "--cpus", cfg["cpus"],
        "--pids-limit", cfg["pids_limit"],
        "--ulimit", "core=0",
        "-e", "AFL_NO_UI=1", "-e", "AFL_SKIP_CPUFREQ=1", "-e", "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1",
        "-v", f"{job_host_dir}/{binary_name}:/target/bin:ro",
        "-v", f"{job_host_dir}/work:/work:rw",
    ]
    if ptrace:
        args += ["--cap-add", "SYS_PTRACE"]
    if hasattr(os, "getuid"):
        # Run as the API's own uid so job files stay removable by the API.
        args += ["--user", f"{os.getuid()}:{os.getgid()}"]
    args.append(cfg["image"])
    return args


class SandboxFuzzSession:
    def __init__(self, config: Optional[Dict[str, Any]] = None,
                 run: Optional[Callable[..., subprocess.CompletedProcess]] = None):
        self.cfg = _cfg(config)
        self._run = run or subprocess.run

    def _host_path(self, local_dir: Path) -> str:
        if not self.cfg["host_work_root"]:
            return str(local_dir)
        rel = local_dir.relative_to(Path(self.cfg["work_root"]))
        return str(Path(self.cfg["host_work_root"]) / rel).replace("\\", "/")

    def run(self, binary_path: str, *, duration_seconds: int = 300, input_mode: str = "stdin",
            seeds: Optional[List[bytes]] = None, progress: Optional[Callable[[str, float], None]] = None) -> Dict[str, Any]:
        if input_mode not in {"stdin", "file"}:
            raise ValueError("input_mode must be 'stdin' or 'file'")
        duration_seconds = max(10, min(int(duration_seconds), 6 * 3600))
        support = elf_support(binary_path)
        if not support["supported"]:
            return {"status": "unsupported", "reason": support["reason"], "crashes": []}

        if not _JOB_SLOTS.acquire(blocking=False):
            return {"status": "busy", "reason": "another sandbox job is running", "crashes": []}
        job_dir = Path(self.cfg["work_root"]) / f"siorf-sandbox-{uuid.uuid4().hex[:12]}"
        started = time.time()
        try:
            (job_dir / "work" / "seeds").mkdir(parents=True)
            (job_dir / "work" / "replay").mkdir(parents=True)
            shutil.copyfile(binary_path, job_dir / "target")
            os.chmod(job_dir / "target", 0o555)
            for i, seed in enumerate(seeds or DEFAULT_SEEDS):
                (job_dir / "work" / "seeds" / f"seed{i:03d}").write_bytes(seed[:1 << 20] or b"\n")
            host_dir = self._host_path(job_dir)

            fuzz_mode = self._fuzz_mode()
            if progress:
                progress("fuzzing", 0.05)
            fuzz = self._fuzz(host_dir, duration_seconds, input_mode, fuzz_mode)
            # AFL++ writes to out/default/ (single main instance) in most builds
            # and straight to out/ in others (e.g. Debian's 4.04c).
            out_root = job_dir / "work" / "out"
            afl_dir = out_root / "default" if (out_root / "default").is_dir() else out_root
            # Crash names: "id:000000,sig:11,..." or "id000000,sig06,..."; the dir also holds README.txt.
            crash_files = sorted((afl_dir / "crashes").glob("id*"))
            stats = _read_fuzzer_stats(afl_dir / "fuzzer_stats") or _read_plot_data(afl_dir / "plot_data")
            fuzzer_ran = (afl_dir / "queue").is_dir()

            findings = []
            replayed = 0
            for idx, crash in enumerate(crash_files[: self.cfg["max_crashes_replayed"]]):
                if progress:
                    progress("replaying", 0.6 + 0.35 * idx / max(1, len(crash_files)))
                data = crash.read_bytes()
                replay_name = f"crash{idx:04d}"
                (job_dir / "work" / "replay" / replay_name).write_bytes(data)
                replays = [parse_gdb_output(self._replay(host_dir, replay_name, input_mode)) for _ in range(2)]
                replayed += 1
                f = crash_finding(data, replays, input_mode=input_mode)
                if f:
                    findings.append(f)

            unique = dedupe(findings)
            # A run only counts as completed when AFL actually produced its
            # working directory; exit code 0 alone is not evidence it fuzzed.
            ok = fuzzer_ran and (fuzz.returncode in (0, None) or bool(crash_files))
            return {
                "status": "completed" if ok else "error",
                "reason": None if ok else "fuzzer did not start; see fuzzer_error",
                "engine": f"afl++ {fuzz_mode} + gdb replay",
                "fuzz_mode": fuzz_mode,
                # QEMU mode feeds edge coverage back to the mutator; -n mode
                # mutates blindly and reaches fewer deep code paths.
                "coverage_guided": fuzz_mode == "qemu",
                "image": self.cfg["image"],
                "input_mode": input_mode,
                "duration_seconds": duration_seconds,
                "elapsed_seconds": round(time.time() - started, 1),
                "execs_done": stats.get("execs_done"),
                "paths_found": stats.get("corpus_count") or stats.get("paths_total"),
                "saved_crashes": len(crash_files),
                "crashes_replayed": replayed,
                "unique_crashes": len(unique),
                "crashes": unique,
                "fuzzer_error": None if ok else (f"{fuzz.stdout or ''}\n{fuzz.stderr or ''}").strip()[-1500:],
                "hardening": ["network none", "read-only rootfs", "cap-drop ALL", "no-new-privileges",
                              f"memory {self.cfg['memory']}", f"cpus {self.cfg['cpus']}", f"pids {self.cfg['pids_limit']}"],
            }
        finally:
            _JOB_SLOTS.release()
            _force_rmtree(job_dir)

    def _fuzz_mode(self) -> str:
        """'qemu' when the image ships afl-qemu-trace, else 'non_instrumented'."""
        probe = [self.cfg["docker"], "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                 "--entrypoint", "sh", self.cfg["image"], "-c", "command -v afl-qemu-trace"]
        try:
            res = self._run(probe, capture_output=True, text=True, timeout=60, check=False)
        except (OSError, subprocess.SubprocessError):
            return "non_instrumented"
        return "qemu" if res.returncode == 0 and (res.stdout or "").strip() else "non_instrumented"

    def _fuzz(self, host_dir: str, duration: int, input_mode: str, fuzz_mode: str = "qemu") -> subprocess.CompletedProcess:
        cmd = docker_run_args(self.cfg, job_host_dir=host_dir, binary_name="target") + [
            "afl-fuzz", "-Q" if fuzz_mode == "qemu" else "-n", "-i", "/work/seeds", "-o", "/work/out",
            "-V", str(duration), "-t", str(self.cfg["exec_timeout_ms"]), "-m", "none", "--", "/target/bin",
        ]
        if input_mode == "file":
            cmd.append("@@")
        try:
            return self._run(cmd, capture_output=True, text=True, timeout=duration + 180, check=False)
        except subprocess.TimeoutExpired as exc:
            return subprocess.CompletedProcess(cmd, None, stdout=str(exc.stdout or ""), stderr="fuzzer wall-clock timeout")

    def _replay(self, host_dir: str, replay_name: str, input_mode: str) -> str:
        gdb = ["gdb", "-q", "-batch", "-nx", "-ex", "set pagination off", "-ex", "set confirm off"]
        if input_mode == "stdin":
            gdb += ["-ex", f"run < /work/replay/{replay_name}", "-ex", "bt 20", "--args", "/target/bin"]
        else:
            gdb += ["-ex", "run", "-ex", "bt 20", "--args", "/target/bin", f"/work/replay/{replay_name}"]
        cmd = docker_run_args(self.cfg, job_host_dir=host_dir, binary_name="target", ptrace=True) + \
            ["timeout", "-s", "KILL", str(self.cfg["replay_timeout_s"])] + gdb
        try:
            proc = self._run(cmd, capture_output=True, text=True, timeout=self.cfg["replay_timeout_s"] + 60, check=False)
        except subprocess.TimeoutExpired:
            return ""
        return f"{proc.stdout or ''}\n{proc.stderr or ''}"


def _force_rmtree(path: Path) -> None:
    """rmtree that also removes the read-only target copy (needed on Windows)."""
    import stat

    def _onerror(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if path.exists():
        shutil.rmtree(path, onerror=_onerror)


def _read_plot_data(path: Path) -> Dict[str, Any]:
    """Last row of AFL's plot_data ("# relative_time, ..., total_execs, ...") as stats."""
    try:
        lines = [l for l in path.read_text(errors="ignore").splitlines() if l.strip()]
    except OSError:
        return {}
    if len(lines) < 2 or not lines[0].startswith("#"):
        return {}
    header = [h.strip() for h in lines[0].lstrip("#").split(",")]
    values = [v.strip() for v in lines[-1].split(",")]
    row = dict(zip(header, values))
    stats: Dict[str, Any] = {}
    for src, dst in (("total_execs", "execs_done"), ("corpus_count", "corpus_count"), ("paths_total", "paths_total"),
                     ("saved_crashes", "saved_crashes"), ("unique_crashes", "saved_crashes")):
        if row.get(src, "").isdigit():
            stats[dst] = int(row[src])
    return stats


def _read_fuzzer_stats(path: Path) -> Dict[str, Any]:
    stats: Dict[str, Any] = {}
    try:
        for line in path.read_text(errors="ignore").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                v = v.strip()
                stats[k.strip()] = int(v) if v.isdigit() else v
    except OSError:
        pass
    return stats
