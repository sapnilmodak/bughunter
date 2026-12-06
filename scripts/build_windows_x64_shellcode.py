#!/usr/bin/env python3
"""
NASM helpers for Windows x64 shellcode blobs (no vendored .asm or binaries).

Place your own sources under:
  siorf/binary_analysis/shellcode/asm/windows_x64/
    - single_shell_bind_tcp.asm  → blobs/win_x64_bind_tcp.bin (505 bytes)
    - single_winexec.asm         → blobs/win_x64_exec_prefix.bin (prefix only, no command)

Commands:
  build-bind        Assemble bind single → blobs/win_x64_bind_tcp.bin
  build-exec-prefix Assemble WinExec stub only → blobs/win_x64_exec_prefix.bin
  build-exec        Assemble stub + UTF-8 command + NUL → -o path
  verify-bind       NASM bind output: size 505 + port patch marker (optional vs blob)
  verify-exec       NASM exec prefix: size stable (optional vs blob)

Requires: nasm on PATH (https://nasm.us).
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ASM_DIR = ROOT / "siorf" / "binary_analysis" / "shellcode" / "asm" / "windows_x64"
BIND_SRC = ASM_DIR / "single_shell_bind_tcp.asm"
WINEXEC_SRC = ASM_DIR / "single_winexec.asm"
BLOB_DIR = ROOT / "siorf" / "binary_analysis" / "shellcode" / "blobs"
BLOB_BIND = BLOB_DIR / "win_x64_bind_tcp.bin"
BLOB_EXEC_PREFIX = BLOB_DIR / "win_x64_exec_prefix.bin"


def _nasm() -> str | None:
    return shutil.which("nasm")


def _require_asm(path: Path, label: str) -> None:
    if not path.is_file():
        print(
            f"Missing {label}: {path}\n"
            f"Add your NASM source under {ASM_DIR} and retry.",
            file=sys.stderr,
        )
        raise SystemExit(3)


def _run_nasm_to_output(src: Path, out: Path) -> None:
    nasm = _nasm()
    if not nasm:
        print("nasm not on PATH; install from https://nasm.us", file=sys.stderr)
        raise SystemExit(2)
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.check_call(
        [nasm, "-f", "bin", f"-I{ASM_DIR}", "-o", str(out.resolve()), str(src.resolve())]
    )


def _cmd_build_bind() -> int:
    _require_asm(BIND_SRC, "single_shell_bind_tcp.asm")
    _run_nasm_to_output(BIND_SRC, BLOB_BIND)
    size = BLOB_BIND.stat().st_size
    print(f"Wrote {BLOB_BIND} ({size} bytes)")
    return 0 if size > 0 else 1


def _cmd_build_exec_prefix() -> int:
    _require_asm(WINEXEC_SRC, "single_winexec.asm")
    _run_nasm_to_output(WINEXEC_SRC, BLOB_EXEC_PREFIX)
    size = BLOB_EXEC_PREFIX.stat().st_size
    print(f"Wrote {BLOB_EXEC_PREFIX} ({size} bytes)")
    return 0 if size > 0 else 1


def _cmd_verify_bind() -> int:
    from siorf.binary_analysis.shellcode.windows_x64_payloads import (
        WIN_X64_BIND_SINGLE_SIZE,
        patch_bind_tcp_port,
    )

    _require_asm(BIND_SRC, "single_shell_bind_tcp.asm")
    if not _nasm():
        print("nasm not on PATH; cannot verify", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as td:
        t = Path(td) / "bind.bin"
        _run_nasm_to_output(BIND_SRC, t)
        got = t.read_bytes()
    if len(got) != WIN_X64_BIND_SINGLE_SIZE:
        print(
            f"bind: expected {WIN_X64_BIND_SINGLE_SIZE} bytes, got {len(got)}",
            file=sys.stderr,
        )
        return 1
    if b"\x49\xBC" not in got:
        print("bind: missing mov r12 (0x49 0xBC)", file=sys.stderr)
        return 1
    try:
        patch_bind_tcp_port(got, 5555)
    except RuntimeError as exc:
        print(f"bind: port patch failed: {exc}", file=sys.stderr)
        return 1
    if BLOB_BIND.is_file():
        on_disk = BLOB_BIND.read_bytes()
        if on_disk != got:
            h1 = hashlib.sha256(on_disk).hexdigest()[:12]
            h2 = hashlib.sha256(got).hexdigest()[:12]
            print(
                f"verify-bind: NASM output differs from {BLOB_BIND} "
                f"(sha256 {h1} vs {h2})",
                file=sys.stderr,
            )
            return 1
    print("verify-bind: OK")
    return 0


def _cmd_verify_exec() -> int:
    _require_asm(WINEXEC_SRC, "single_winexec.asm")
    if not _nasm():
        print("nasm not on PATH; cannot verify", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as td:
        t = Path(td) / "exec_stub.bin"
        _run_nasm_to_output(WINEXEC_SRC, t)
        got = t.read_bytes()
    if len(got) < 32:
        print(f"exec prefix: unexpectedly short ({len(got)} bytes)", file=sys.stderr)
        return 1
    if BLOB_EXEC_PREFIX.is_file():
        want = BLOB_EXEC_PREFIX.read_bytes()
        if want != got:
            print(
                f"verify-exec: NASM output differs from {BLOB_EXEC_PREFIX} "
                f"({len(got)} vs {len(want)} bytes)",
                file=sys.stderr,
            )
            return 1
    print("verify-exec: OK")
    return 0


def _cmd_build_exec_with_command(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description="WinExec shellcode: NASM stub + command bytes")
    p.add_argument("command", help="Command string for WinExec")
    p.add_argument("-o", "--output", type=Path, required=True)
    args = p.parse_args(argv)
    _require_asm(WINEXEC_SRC, "single_winexec.asm")
    nasm = _nasm()
    if not nasm:
        print("nasm not on PATH", file=sys.stderr)
        return 1
    cmd = args.command.encode("utf-8")
    if b"\x00" in cmd:
        print("command must not contain NUL", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        asm_out = tdir / "exec_gen.asm"
        asm_out.write_text(
            WINEXEC_SRC.read_text(encoding="utf-8")
            + f" db {', '.join(f'0x{b:02x}' for b in cmd)}, 0\n",
            encoding="utf-8",
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.check_call(
            [
                nasm,
                "-f",
                "bin",
                f"-I{ASM_DIR}",
                "-o",
                str(args.output.resolve()),
                str(asm_out),
            ],
            cwd=str(tdir),
        )
    print(f"Wrote {args.output} ({args.output.stat().st_size} bytes)")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(
        description="NASM build for Windows x64 shellcode blobs (bring your own .asm)",
    )
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("build-bind", help="single_shell_bind_tcp.asm → blobs/win_x64_bind_tcp.bin")
    sub.add_parser(
        "build-exec-prefix",
        help="single_winexec.asm (no command) → blobs/win_x64_exec_prefix.bin",
    )
    sub.add_parser("verify-bind", help="Check NASM bind output layout / optional match blob")
    sub.add_parser("verify-exec", help="Check NASM exec stub / optional match blob")
    p_exec = sub.add_parser("build-exec", help="stub + command → raw .bin")
    p_exec.add_argument("command", help="Command string for WinExec")
    p_exec.add_argument("-o", "--output", type=Path, required=True)
    args = p.parse_args()
    if args.action == "build-bind":
        return _cmd_build_bind()
    if args.action == "build-exec-prefix":
        return _cmd_build_exec_prefix()
    if args.action == "verify-bind":
        return _cmd_verify_bind()
    if args.action == "verify-exec":
        return _cmd_verify_exec()
    if args.action == "build-exec":
        return _cmd_build_exec_with_command([args.command, "-o", str(args.output)])
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
