#!/usr/bin/env python3
"""Assemble single_winexec.asm + command using NASM (maintainer / CI).

Preferred: `python scripts/build_windows_x64_shellcode.py build-exec <cmd> -o out.bin`
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("command", help="Command string for WinExec")
    p.add_argument("-o", "--output", type=Path, required=True)
    args = p.parse_args()
    script = ROOT / "scripts" / "build_windows_x64_shellcode.py"
    return subprocess.call(
        [
            sys.executable,
            str(script),
            "build-exec",
            args.command,
            "-o",
            str(args.output),
        ],
        cwd=str(ROOT),
    )


if __name__ == "__main__":
    raise SystemExit(main())
