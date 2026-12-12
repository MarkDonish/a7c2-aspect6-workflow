# A7C2 2.01 Boot-Guard & Reverse-Delta Prototypes (Milestone 1)

100% pure offline Milestone 1 implementation for the Sony A7C II (`ILCE-7CM2 2.01`) custom anti-brick base.

## Components

- [`include/a7c2_guard_abi.h`](include/a7c2_guard_abi.h): Binary ABI definitions (`GuardState` 64 B, `ArdHeader` 32 B, `ArdFileHeader` 48 B, `ArdChunkHeader` 16 B, `BmfHeader` 32 B, `BmfEntryHeader` 40 B) and camera paths.
- [`src/start.S`](src/start.S), [`src/syscalls.h`](src/syscalls.h), [`src/sha256.h`](src/sha256.h), [`src/bootin_shim.c`](src/bootin_shim.c): Freestanding `-nostdlib` AArch64 static Boot-Guard Shim (`bootin_shim.elf`) implementing:
  - Fail-Open stock boot (`/usr/bin/bootin.real.elf`) on missing/corrupt state or unmounted SD;
  - `GuardState` CRC-32-protected watchdog counter (`boot_pending`) + background watchdog child (`clone`);
  - Streaming two-pass `ARD1` Reverse-Delta restoration (`pwrite64` + `ftruncate` + built-in SHA-256 verification, `/usr` `rw` -> `ro` remount guard, idempotent retry after mid-rollback power-cut);
  - `WBI2` drop (`/sys/power/image_drop` = `'1'`, `/sys/power/image_mode` = `'0'`);
  - `BMF1` SD card (`ext2` / `vfat`) atomic SHA-256 verification and `MS_BIND` mounts;
  - Layer 3 Software Fastboot escalation (`/usr/bin/sen.elf &` + transient `bootin.real.elf dmode=1`).
- [`tools/build_shim.py`](tools/build_shim.py): Compiles and ELF-audits `bootin_shim.elf` using `.venv` `ziglang` (`aarch64-linux-musl`).
- [`tools/ard_tool.py`](tools/ard_tool.py): Host-side macOS CLI & library for `GuardState`, coalesced Reverse-Delta `ARD1`, and `BMF1` manifests.
- [`tools/run_sony_kernel_qemu.py`](tools/run_sony_kernel_qemu.py): Boots Sony's unmodified `vmlinux.bin` (`4.9.337-scel+`) on macOS Homebrew `qemu-system-aarch64` + `dtc` using Sony's `busybox`, `mkdosfs`, and glibc 2.25 runtime.
- [`tests/arm64_sandbox.py`](tests/arm64_sandbox.py), [`tests/test_ard_tool.py`](tests/test_ard_tool.py), [`tests/test_bootin_shim_arm64.py`](tests/test_bootin_shim_arm64.py), [`tests/test_sony_kernel_qemu.py`](tests/test_sony_kernel_qemu.py): Offline 145 MiB real-firmware Reverse-Delta stress test, 9-scenario Unicorn ARM64 crash suite, and 6-scenario real Sony `4.9.337-scel+` QEMU kernel integration suite.
