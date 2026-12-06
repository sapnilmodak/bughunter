# Binary Analysis Toolkit

This deployment can bootstrap a production reverse-engineering toolkit for binary, firmware, and filesystem-heavy investigations.

Enable it during remote deployment:

```bash
INSTALL_BINARY_TOOLKIT=1 ./scripts/deploy_remote.sh /tmp/bug-hunter-deploy.zip /opt/bug-hunter
```

The toolkit installer adds:

- Bootloader, firmware, and nested image triage helpers such as `binwalk`, `ubi-reader`, `mtd-utils`, `squashfs-tools`, and `sleuthkit`.
- Mount and filesystem support such as `fdisk`, `kpartx`, `dosfstools`, `xfsprogs`, `util-linux`, archive utilities, and optional extras like `btrfs-progs` and `erofs-utils`.
- Hex dump and quick editing helpers such as `hexdump`, `xxd`, and optional `hexedit`.
- Linker and interpreter inspection helpers such as `readelf`, `objdump`, `llvm-objdump`, `strings`, `elfutils`, `gdb`, and `patchelf`.
- AFL++-style fuzzing prerequisites such as `afl++`, `clang`, `llvm`, and `qemu-user-static`.
- Real archive tooling for `zip`, `rar`, `7z`, `tar`, `gz`, and `xz` families via `7z`, `tar`, `unzip`, and `unar` or `unrar`.

Production guarantees:

- The installer validates required commands after package installation and fails fast if core tooling is missing.
- A successful install writes `/etc/bug-hunter/binary-toolkit.manifest` with `mode=production` and `validated=true`.
- No mock, dummy, simulated, or temporary toolkit path is used in this deployment flow.

Notes:

- The application already exposes built-in static analysis, disassembly, hex-view, function recovery, CFG, exploit scaffolding, and AFL-style mutation strategies.
- GUI decompilers are not installed automatically. For full desktop reversing workflows, keep `Ghidra`, `Cutter/Rizin`, `IDA Free`, or `Binary Ninja` available on analyst workstations.
- Optional extras still vary by Ubuntu or Debian release, but the production-required command set is validated and must pass.
