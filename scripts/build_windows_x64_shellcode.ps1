# Requires NASM and .asm under siorf/binary_analysis/shellcode/asm/windows_x64/
$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$env:PYTHONPATH = $Root
Set-Location $Root
if (-not (Get-Command nasm -ErrorAction SilentlyContinue)) {
  Write-Error "nasm not on PATH; install NASM and add single_shell_bind_tcp.asm"
  exit 2
}
python (Join-Path $Root "scripts\build_windows_x64_shellcode.py") build-bind
