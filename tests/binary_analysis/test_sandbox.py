"""Sandboxed dynamic testing: crash triage parsing and the session flow (docker faked)."""

import base64
import subprocess
from pathlib import Path

from siorf.benchmarks.elf_fixtures import EM_AARCH64, ET_DYN, build_elf
from siorf.binary_analysis.findings import recover_vulnerabilities, visible
from siorf.binary_analysis.sandbox import SandboxFuzzSession, crash_finding, dedupe, elf_support, parse_gdb_output

GDB_SEGV = """\
Program received signal SIGSEGV, Segmentation fault.
0x0000555555555189 in parse_record (buf=0x7fffffffe000 "AAAA") at parser.c:42
42	    out->len = *p;
#0  0x0000555555555189 in parse_record (buf=0x7fffffffe000 "AAAA") at parser.c:42
#1  0x00005555555551f0 in main (argc=1, argv=0x7fffffffe1a8) at main.c:9
"""

GDB_HEAP = """\
free(): double free detected in tcache 2

Program received signal SIGABRT, Aborted.
__pthread_kill_implementation (no_tid=0, signo=6, threadid=140737351481152) at ./nptl/pthread_kill.c:44
#0  __pthread_kill_implementation (no_tid=0, signo=6, threadid=140737351481152) at ./nptl/pthread_kill.c:44
#1  0x00007ffff7e2b26e in __GI_raise (sig=sig@entry=6) at ../sysdeps/posix/raise.c:26
#2  0x00007ffff7e0e8ff in __GI_abort () at ./stdlib/abort.c:79
#3  0x00007ffff7e6f7b6 in __libc_message (...) at ../sysdeps/posix/libc_fatal.c:155
#4  0x00007ffff7e86fe5 in malloc_printerr (str=...) at ./malloc/malloc.c:5664
#5  0x0000555555555210 in release_item (it=0x5555555592a0) at items.c:77
#6  0x0000555555555250 in main () at main.c:20
"""

GDB_SMASH = "*** stack smashing detected ***: terminated\n\nProgram received signal SIGABRT, Aborted.\n#0  0x00007ffff7e4a9fc in __pthread_kill_implementation () \n#1  0x0000555555555180 in copy_name () at n.c:5\n"
GDB_CLEAN = "[Inferior 1 (process 41) exited normally]\nNo stack.\n"
GDB_EXIT3 = "[Inferior 1 (process 41) exited with code 03]\n"
ASAN = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011\n"


# Real gdb output from the sandbox E2E run (Debian bookworm, libc without debug symbols).
REAL_SMASH_SHORT = """\
Program received signal SIGABRT, Aborted.
#0  0x00007c7e57015eec in ?? () from /lib/x86_64-linux-gnu/libc.so.6
#1  0x00007c7e56fc6fb2 in raise () from /lib/x86_64-linux-gnu/libc.so.6
#2  0x00007c7e56fb1472 in abort () from /lib/x86_64-linux-gnu/libc.so.6
#3  0x00007c7e5700a42f in ?? () from /lib/x86_64-linux-gnu/libc.so.6
#4  0x00007c7e570a3212 in __fortify_fail () from /lib/x86_64-linux-gnu/libc.so.6
#5  0x00007c7e570a31f0 in __stack_chk_fail () from /lib/x86_64-linux-gnu/libc.so.6
#6  0x000057f770cfd265 in parse (buf=0x7ffedab439a0 "NAME", 'A' <repeats 25 times>, n=29) at vulnerable.c:17
#7  0x000057f770cfd2c4 in main () at vulnerable.c:22
"""
REAL_SMASH_LONG = """\
*** stack smashing detected ***: terminated
Program received signal SIGABRT, Aborted.
#0  0x000071dfe2d59eec in ?? () from /lib/x86_64-linux-gnu/libc.so.6
#1  0x000071dfe2d0afb2 in raise () from /lib/x86_64-linux-gnu/libc.so.6
#2  0x000071dfe2cf5472 in abort () from /lib/x86_64-linux-gnu/libc.so.6
#3  0x000071dfe2d4e42f in ?? () from /lib/x86_64-linux-gnu/libc.so.6
#4  0x000071dfe2de7212 in __fortify_fail () from /lib/x86_64-linux-gnu/libc.so.6
#5  0x000071dfe2de71f0 in __stack_chk_fail () from /lib/x86_64-linux-gnu/libc.so.6
#6  0x00005c26d0fc8265 in parse (buf=0x7ffdd9c834f0 'B' <repeats 75 times>, n=75) at vulnerable.c:17
#7  0x4242424242424242 in ?? ()
#8  0x4242424242424242 in ?? ()
"""


def test_frame_location_read_even_when_args_hold_parentheses():
    out = ("Program received signal SIGABRT, Aborted.\n"
           "#6  0x000055 in parse (buf=0x4141 <error: Cannot access memory at address 0x4141>, n=(size_t) 63) at vulnerable.c:17\n")
    r = parse_gdb_output("*** stack smashing detected ***\n" + out)
    assert r.frames[0]["function"] == "parse" and r.frames[0]["location"] == "vulnerable.c:17"
    assert r.stack_hash == parse_gdb_output("*** stack smashing detected ***\n" + REAL_SMASH_SHORT).stack_hash


def test_real_stack_smash_variants_dedupe_and_point_at_program_frame():
    a = parse_gdb_output("*** stack smashing detected ***: terminated\n" + REAL_SMASH_SHORT)
    b = parse_gdb_output(REAL_SMASH_LONG)
    assert a.kind == b.kind == "stack_buffer_overflow"
    assert a.stack_hash == b.stack_hash  # garbage frames below `parse` must not split the bug
    fa = crash_finding(b"N" * 29, [a, a], input_mode="stdin")
    fb = crash_finding(b"N" * 75, [b, b], input_mode="stdin")
    [only] = dedupe([fa, fb])
    assert only["evidence"]["input_size"] == 29
    assert "in parse (vulnerable.c:17)" in only["description"] and "libc" not in only["description"]


def test_parse_segv_frames_and_hash():
    r = parse_gdb_output(GDB_SEGV)
    assert r.signal == "SIGSEGV" and r.kind == "invalid_memory_access"
    assert [f["function"] for f in r.frames] == ["parse_record", "main"]
    assert r.stack_hash and r.stack_hash == parse_gdb_output(GDB_SEGV).stack_hash


def test_parse_heap_corruption_skips_libc_frames():
    r = parse_gdb_output(GDB_HEAP)
    assert r.kind == "heap_corruption"
    f = crash_finding(b"x" * 12, [r, parse_gdb_output(GDB_HEAP)], input_mode="stdin")
    assert f["severity"] == "high" and f["evidence"]["cwe"] == "CWE-787"
    assert "release_item" in f["description"]


def test_parse_stack_smash_asan_and_clean_exit():
    assert parse_gdb_output(GDB_SMASH).kind == "stack_buffer_overflow"
    assert parse_gdb_output(ASAN).kind == "asan_heap_buffer_overflow"
    clean = parse_gdb_output(GDB_CLEAN)
    assert clean.signal is None and clean.exit_code == 0
    assert parse_gdb_output(GDB_EXIT3).exit_code == 3
    assert crash_finding(b"a", [clean, clean], input_mode="stdin") is None


def test_flaky_crash_is_not_confirmed():
    f = crash_finding(b"a", [parse_gdb_output(GDB_SEGV), parse_gdb_output(GDB_CLEAN)], input_mode="file")
    assert f["confidence_tier"] == "needs_review" and f["type"] == "intermittent_crash" and f["severity"] == "low"


def test_dedupe_keeps_smallest_confirmed():
    big = crash_finding(b"A" * 100, [parse_gdb_output(GDB_SEGV)] * 2, input_mode="stdin")
    small = crash_finding(b"A" * 4, [parse_gdb_output(GDB_SEGV)] * 2, input_mode="stdin")
    [only] = dedupe([big, small])
    assert only["evidence"]["input_size"] == 4


def test_elf_support(tmp_path):
    assert elf_support(build_elf(tmp_path / "ok", e_type=ET_DYN, interp=True))["supported"]
    assert not elf_support(build_elf(tmp_path / "arm", e_type=ET_DYN, machine=EM_AARCH64))["supported"]
    (tmp_path / "pe.exe").write_bytes(b"MZ" + b"\x00" * 64)
    assert not elf_support(str(tmp_path / "pe.exe"))["supported"]


class FakeDocker:
    """Stands in for subprocess.run; records commands and plays AFL / gdb."""

    def __init__(self, crash_inputs, gdb_outputs, qemu=True, layout="default", start=True):
        self.crash_inputs = crash_inputs
        self.gdb_outputs = list(gdb_outputs)
        self.qemu = qemu
        self.layout = layout  # "default": out/default/... (upstream); "flat": out/... (Debian 4.04c)
        self.start = start    # False: afl-fuzz exits 0 without creating its output
        self.commands = []

    def __call__(self, cmd, **kwargs):
        if "command -v afl-qemu-trace" in cmd:
            ok = self.qemu
            return subprocess.CompletedProcess(cmd, 0 if ok else 1, stdout="/usr/bin/afl-qemu-trace\n" if ok else "", stderr="")
        self.commands.append(cmd)
        work = next(a.split(":/work:")[0] for a in cmd if isinstance(a, str) and a.endswith(":/work:rw"))
        if "afl-fuzz" in cmd:
            if not self.start:
                return subprocess.CompletedProcess(cmd, 0, stdout="[-] PROGRAM ABORT : something", stderr="")
            afl_dir = Path(work) / "out" / ("default" if self.layout == "default" else "")
            crashes = afl_dir / "crashes"
            crashes.mkdir(parents=True)
            (afl_dir / "queue").mkdir()
            for i, data in enumerate(self.crash_inputs):
                (crashes / f"id{i:06d},sig11").write_bytes(data)  # Debian naming; ':' is invalid on Windows
            (crashes / "README.txt").write_text("afl readme")
            if self.layout == "default":
                (afl_dir / "fuzzer_stats").write_text("execs_done        : 12345\ncorpus_count      : 17\n")
            else:  # real Debian 4.04c plot_data format
                (afl_dir / "plot_data").write_text(
                    "# relative_time, cycles_done, cur_item, corpus_count, pending_total, pending_favs, map_size, "
                    "saved_crashes, saved_hangs, max_depth, execs_per_sec, total_execs, edges_found\n"
                    "15, 2, 0, 1, 0, 0, 0.00%, 7, 0, 1, 405.02, 6256, 0\n")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=self.gdb_outputs.pop(0), stderr="")


# host_work_root pinned to work_root itself (not "") below: _cfg() does
# `c.get("host_work_root") or os.getenv(...) or ""`, so an explicit "" is
# just as falsy as "not provided" and still falls through to
# SIORF_SANDBOX_HOST_WORK_ROOT from the real environment - production sets
# that (Docker-outside-of-Docker needs the daemon's own view of the bind
# mount), which would otherwise make _host_path() translate to a path
# FakeDocker never wrote files under, failing these with "fuzzer did not
# start" even though nothing about SandboxFuzzSession itself is broken.
# Setting host_work_root == work_root makes that translation a no-op,
# matching what FakeDocker/these assertions actually expect.
def test_session_flow_hardening_and_tiers(tmp_path):
    target = build_elf(tmp_path / "prog", e_type=ET_DYN, interp=True)
    fake = FakeDocker(
        crash_inputs=[b"AAAA", b"AAAAAAAA", b"BB"],
        # crash 0 & 1: same SEGV stack (dedupe to one); crash 2: flaky.
        gdb_outputs=[GDB_SEGV, GDB_SEGV, GDB_SEGV, GDB_SEGV, GDB_HEAP, GDB_CLEAN],
    )
    out = SandboxFuzzSession(config={"work_root": str(tmp_path), "docker": "docker", "host_work_root": str(tmp_path)}, run=fake).run(
        target, duration_seconds=60, input_mode="file")

    assert out["status"] == "completed" and out["execs_done"] == 12345
    assert out["saved_crashes"] == 3 and out["crashes_replayed"] == 3 and out["unique_crashes"] == 2
    confirmed = [c for c in out["crashes"] if c["confidence_tier"] == "confirmed"]
    assert len(confirmed) == 1 and confirmed[0]["evidence"]["input_size"] == 4
    assert base64.b64decode(confirmed[0]["evidence"]["input_b64"]) == b"AAAA"

    fuzz_cmd = fake.commands[0]
    for flag in ("--network", "none", "--read-only", "--cap-drop", "ALL", "no-new-privileges", "--pids-limit"):
        assert flag in fuzz_cmd
    assert "SYS_PTRACE" not in fuzz_cmd                         # only replays get ptrace
    assert fuzz_cmd[-1] == "@@" and "-Q" in fuzz_cmd            # QEMU mode, file input
    assert any(a.endswith(":/target/bin:ro") for a in fuzz_cmd)
    assert all("SYS_PTRACE" in c for c in fake.commands[1:])
    assert len(fake.commands) == 1 + 3 * 2                       # each crash replayed twice
    assert not list(tmp_path.glob("siorf-sandbox-*"))            # job dir cleaned up
    assert out["fuzz_mode"] == "qemu" and out["coverage_guided"] is True


def test_debian_flat_output_layout_and_plot_data(tmp_path):
    target = build_elf(tmp_path / "prog", e_type=ET_DYN, interp=True)
    fake = FakeDocker(crash_inputs=[b"NAMEAAAAAAAAAAAAAAAAAAAAAAAA"], gdb_outputs=[GDB_SMASH, GDB_SMASH], layout="flat")
    out = SandboxFuzzSession(config={"work_root": str(tmp_path), "docker": "docker", "host_work_root": str(tmp_path)}, run=fake).run(target)
    assert out["status"] == "completed" and out["execs_done"] == 6256 and out["saved_crashes"] == 1
    assert out["crashes"][0]["evidence"]["crash_kind"] == "stack_buffer_overflow"


def test_fuzzer_that_never_started_is_an_error_not_completed(tmp_path):
    target = build_elf(tmp_path / "prog", e_type=ET_DYN, interp=True)
    out = SandboxFuzzSession(config={"work_root": str(tmp_path), "docker": "docker", "host_work_root": str(tmp_path)},
                             run=FakeDocker([], [], start=False)).run(target)
    assert out["status"] == "error" and "PROGRAM ABORT" in out["fuzzer_error"]


def test_session_falls_back_to_non_instrumented_without_qemu(tmp_path):
    target = build_elf(tmp_path / "prog", e_type=ET_DYN, interp=True)
    fake = FakeDocker(crash_inputs=[], gdb_outputs=[], qemu=False)
    out = SandboxFuzzSession(config={"work_root": str(tmp_path), "docker": "docker", "host_work_root": str(tmp_path)}, run=fake).run(target)
    assert out["fuzz_mode"] == "non_instrumented" and out["coverage_guided"] is False
    assert "-n" in fake.commands[0] and "-Q" not in fake.commands[0]


def test_session_rejects_unsupported_and_reports_reason(tmp_path):
    arm = build_elf(tmp_path / "arm", e_type=ET_DYN, machine=EM_AARCH64)
    out = SandboxFuzzSession(config={"work_root": str(tmp_path), "host_work_root": str(tmp_path)}, run=FakeDocker([], [])).run(arm)
    assert out["status"] == "unsupported" and "EM_AARCH64" in out["reason"]


def test_sandbox_crashes_flow_into_findings():
    crash = crash_finding(b"AAAA", [parse_gdb_output(GDB_SEGV)] * 2, input_mode="stdin")
    results = {"static_analysis": {"vulnerabilities": []}, "binary_info": {},
               "sandbox_dynamic": {"status": "completed", "crashes": [crash]}}
    shown = visible(recover_vulnerabilities(results, results["static_analysis"], False))
    assert [(v["type"], v["confidence_tier"], v["verification"]) for v in shown] == [
        ("reproducible_crash", "confirmed", "sandbox_replay")]
