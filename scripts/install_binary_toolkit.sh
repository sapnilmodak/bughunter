#!/usr/bin/env bash
set -euo pipefail

log() {
  printf '[binary-toolkit] %s\n' "$1"
}

fail() {
  printf '[binary-toolkit] ERROR: %s\n' "$1" >&2
  exit 1
}

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    fail "run as root"
  fi
}

install_if_available() {
  local pkg
  for pkg in "$@"; do
    if apt-cache show "$pkg" >/dev/null 2>&1; then
      log "Installing optional package: $pkg"
      DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" >/dev/null
    else
      log "Optional package not available in current apt sources: $pkg"
    fi
  done
}

require_command() {
  local cmd="$1"
  local hint="$2"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    fail "Required command '$cmd' is missing after install ($hint)"
  fi
}

require_any_command() {
  local hint="$1"
  shift
  local cmd
  for cmd in "$@"; do
    if command -v "$cmd" >/dev/null 2>&1; then
      return 0
    fi
  done
  fail "None of the required commands are available for $hint: $*"
}

write_manifest() {
  local manifest_dir="/etc/bug-hunter"
  local manifest_path="$manifest_dir/binary-toolkit.manifest"
  mkdir -p "$manifest_dir"
  cat > "$manifest_path" <<'EOF'
status=installed
mode=production
validated=true
required_tools=afl-fuzz,clang,objdump,readelf,strings,patchelf,gdb,fdisk,kpartx,mount,losetup,7z,tar,gzip,xz,unzip,xxd,hexdump,binwalk,ubireader_extract_files,unsquashfs,fls,mmls,fsstat,img_stat,mkfs.ubifs,ubinize,qemu-x86_64-static,qemu-arm-static,qemu-aarch64-static
optional_tools=hexedit,lldb,ltrace,strace,yara,radare2
EOF
  log "Wrote toolkit manifest to $manifest_path"
}

verify_installation() {
  log "Verifying production toolkit commands"
  require_command afl-fuzz "AFL++ fuzzing"
  require_command clang "native fuzz target builds"
  require_command llvm-objdump "LLVM toolchain"
  require_command objdump "GNU disassembly"
  require_command readelf "ELF interpreter and linker inspection"
  require_command strings "binary string extraction"
  require_command patchelf "ELF interpreter/RPATH patching"
  require_command gdb "debugging"
  require_command fdisk "disk layout inspection"
  require_command kpartx "partition mapping"
  require_command mount "util-linux filesystem mounting"
  require_command losetup "util-linux loop device setup"
  require_command 7z "archive extraction"
  require_command tar "tar-family extraction"
  require_command gzip "gzip archive helpers"
  require_command xz "xz archive helpers"
  require_command unzip "zip extraction"
  require_any_command "RAR extraction" unar unrar-free unrar
  require_command xxd "hex dump"
  require_command hexdump "hex dump"
  require_command binwalk "firmware carving"
  require_command ubireader_extract_files "UBI/UBIFS extraction"
  require_command unsquashfs "SquashFS extraction"
  require_command fls "filesystem triage"
  require_command mmls "partition layout triage"
  require_command fsstat "filesystem metadata triage"
  require_command img_stat "disk image metadata triage"
  require_command mkfs.ubifs "mtd-utils UBIFS support"
  require_command ubinize "mtd-utils UBI image support"
  require_command qemu-x86_64-static "QEMU x86_64 user emulation"
  require_command qemu-arm-static "QEMU ARM user emulation"
  require_command qemu-aarch64-static "QEMU AArch64 user emulation"
  write_manifest
}

require_root

log "Refreshing apt index"
apt-get update >/dev/null

CORE_PACKAGES=(
  afl++
  binutils
  bsdextrautils
  build-essential
  cabextract
  clang
  cpio
  gzip
  dosfstools
  elfutils
  fdisk
  file
  gdb
  jq
  kpartx
  liblzma-dev
  libssl-dev
  llvm
  lz4
  mtd-utils
  p7zip-full
  patchelf
  python3
  python3-pip
  python3-venv
  qemu-user-static
  squashfs-tools
  sleuthkit
  tar
  unar
  unzip
  util-linux
  vim-common
  xfsprogs
  xz-utils
  zip
  zstd
)

log "Installing core reverse-engineering and fuzzing packages"
DEBIAN_FRONTEND=noninteractive apt-get install -y "${CORE_PACKAGES[@]}" >/dev/null

OPTIONAL_PACKAGES=(
  btrfs-progs
  erofs-utils
  hexedit
  lld
  lldb
  ltrace
  radare2
  strace
  unrar-free
  yara
)

install_if_available "${OPTIONAL_PACKAGES[@]}"

PIP_PACKAGES=(
  binwalk
  lief
  python-magic
  pyelftools
  ubi-reader
)

log "Installing Python helpers for firmware and binary metadata"
PYTHON_TOOLKIT_VENV="/opt/bug-hunter-binary-toolkit-venv"
python3 -m venv "$PYTHON_TOOLKIT_VENV"
"$PYTHON_TOOLKIT_VENV/bin/python" -m pip install --upgrade pip >/dev/null
"$PYTHON_TOOLKIT_VENV/bin/python" -m pip install --disable-pip-version-check "${PIP_PACKAGES[@]}" >/dev/null
for helper in binwalk ubireader_display_blocks ubireader_display_info ubireader_extract_files ubireader_extract_images ubireader_list_files; do
  if [[ -x "$PYTHON_TOOLKIT_VENV/bin/$helper" ]]; then
    ln -sf "$PYTHON_TOOLKIT_VENV/bin/$helper" "/usr/local/bin/$helper"
  fi
done

verify_installation

cat <<'EOF'
[binary-toolkit] Installed core capabilities:
[binary-toolkit] - firmware and bootloader triage (binwalk, ubi-reader, mtd-utils, squashfs-tools, sleuthkit)
[binary-toolkit] - filesystem and mount helpers (fdisk, kpartx, dosfstools, xfsprogs, util-linux, sleuthkit)
[binary-toolkit] - archive extraction helpers (7z, tar, gzip, xz, unzip, unar or unrar)
[binary-toolkit] - hex dump and editing helpers (hexdump, xxd, optional hexedit)
[binary-toolkit] - disassembly and linker/interpreter inspection (objdump, llvm-objdump, readelf, strings, patchelf, gdb, elfutils)
[binary-toolkit] - AFL++-style fuzzing prerequisites (afl++, clang/llvm toolchain, qemu-user-static)
[binary-toolkit] Production validation completed successfully.
[binary-toolkit] Manual extras still recommended for desktop RE workflows: Ghidra, Cutter/Rizin, IDA Free, Binary Ninja.
EOF
