#!/usr/bin/env sh
# Requires NASM and your .asm under siorf/binary_analysis/shellcode/asm/windows_x64/
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="${ROOT}${PYTHONPATH:+:$PYTHONPATH}"
if ! command -v nasm >/dev/null 2>&1; then
  echo "nasm not found; install NASM and add single_shell_bind_tcp.asm" >&2
  exit 2
fi
exec python3 "$ROOT/scripts/build_windows_x64_shellcode.py" build-bind
