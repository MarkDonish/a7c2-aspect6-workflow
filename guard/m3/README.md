# Milestone 3 — Boot-Guard 安装/卸载管理器、2026-11-23 真机基线反向差分校验与无害自救演练套件

> [!IMPORTANT]
> **历史初版说明**：本 `README` 中的字节数（`bootin_shim.elf=10,672 B`、`23,340 B`）为 M3 初版设计记录；最新经 `PID 505` 硬链接改造与 `2026-11-24` `R1..R6` 防变砖全加固后的实测产物指纹（`bootin_shim.elf=11,816 B / 40fa75c4...`、`m3_guard_worker.so=17,248 B / 8c5c1027...`、峰值暂存 `29,340 B`）及上机命令，请以 [2026-11-24 Codex 独立审查交接文档](../../reports/2026-11-24_A7C2_全套程序防变砖加固与Codex独立审查交接文档.md) 与 [Gate 2 实机防变砖底座演练前置核对单](../../reports/2026-11-23_A7C2_Gate2实机防变砖底座演练前置核对单.md) 为准。

本目录（`guard/m3/`）实现 Sony A7C II（`ILCE-7CM2 2.01`）**Milestone 3 纯机外闭环（100% Pure Offline，`ZERO USB`，`ZERO Camera Writes`）**。

## 1. 安全红线与离线门禁

1. **硬编码离线安全锁**：[`m3_host_manager.py`](tools/m3_host_manager.py) 顶层强制锁定 `M3_LIVE_DEVICE_ENABLED = False`。任何 `--live` 调用在导入 `pyusb`/`pmca` 之前立即抛出 `RuntimeError`。
2. **三大物理防变砖铁律**：
   - **绝不触碰 `/etc/ld.so.preload`**：相机側执行统一采用 `/tmp/jiritsu/libJit.so` 入口。
   - **第一条指令自毁 + 子进程脱钩**：`m3_guard_worker.so` 在 `_init()` 首条系统调用即执行 `SYS_UNLINKAT(AT_FDCWD, "/tmp/jiritsu/libJit.so", 0)`，随后通过 `clone(SIGCHLD)` 脱钩后台工作进程并立即从 `_init()` 返回。
   - **严格闪存写预算（`<= 40 KiB << 1 MiB`）**：单次会话 `/tmp/jiritsu/` 暂存上限硬编码为 `40,960 B`（峰值 `M3_OP_INSTALL_GUARD` 仅 `23,340 B`，占 `40,960 B` 门禁的 `56.98%`、占 1 MiB 硬件红线的 `2.23%`）。

## 2. 目录结构与组件清单

- [`include/m3_installer_abi.h`](include/m3_installer_abi.h)：`M3WorkerRequest`（`276 B`，魔数 `A7M3Q001`）与 `M3WorkerResult`（`204 B`，魔数 `A7M3R001`）二进制 ABI 定义。
- [`src/m3_guard_worker_jit.c`](src/m3_guard_worker_jit.c) & [`tools/build_m3_worker.py`](tools/build_m3_worker.py)：AArch64 `-nostdlib -shared` 原生部署与演练工作库，支持四项原子操作：
  - `M3_OP_STATUS_VERIFY (0)`：只读巡检 `/usr`、`/setting`、`/sys/power/image_mode` 及 `bootin.elf` / `bootin.real.elf` 摘要；
  - `M3_OP_INSTALL_GUARD (1)`：幂等备份原厂 `/usr/bin/bootin.elf`（`23,960 B`, `dab3ce4b...`）至 `/usr/bin/bootin.real.elf`，原子安装 `bootin_shim.elf`（`10,672 B`, `89cee0e7...`），初始化 `/setting/a7c2_guard/state`（`GUARD_MODE_DISABLED`），并恢复 `/usr` 只读挂载與丢弃 WBI 快照；
  - `M3_OP_ARM_HARMLESS_DRILL (2)`：仅针对 `/setting/a7c2_guard/drill_target.bin` 写入 `64 B` 演练载荷、安装 `156 B` `rollback.ard1` 并武装 `GuardState`（`GUARD_MODE_FLASH_DELTA, boot_pending=1`），绝不修改任何业务固件文件；
  - `M3_OP_UNINSTALL_GUARD (3)`：校验 `/usr/bin/bootin.real.elf` SHA-256 等于原厂 `dab3ce4b...` 后原子恢复至 `/usr/bin/bootin.elf`，清理 `/setting/a7c2_guard/*` 并重新只读挂载 `/usr`。
- [`tools/m3_codec.py`](tools/m3_codec.py)：主机侧请求/结果结构体编解码、CRC-32 与 16 字节 Nonce 校验、Markdown 报告渲染器。
- [`tools/m3_host_manager.py`](tools/m3_host_manager.py)：
  - `verify_gate1_full_baseline()`：校验 2026-11-23 真机主/镜像双备份（`80/80` 文件，`6` 核心二进制 + `68` Bank-5 UXC 哈希一致，且真机 `cpapp-b.bin` 的 `0x9c9a..0x20000` `90,982 B` 与 `0x1101da7..0x1140b80` `257,497 B` 净空区 100% 全零）；
  - `build_harmless_drill_bundle()`：生成并自检 `/setting/a7c2_guard/drill_target.bin` 无害自救演练包（`64 B -> 41 B` 覆写+截断回退，SHA-256 100% 还原）；
  - `verify_live_20261123_reverse_delta_preservation()`：在 2026-11-23 真机提取的 `appFw.so`（`eaad8076...`）、`cpapp-b.bin`（`3b2454be...`）、`image_00_32_IPSX.uxc`（`0c71a16e...`）及中英文 UXC 上模拟 2.35:1 净空区/空闲槽修改并执行 `ARD1` 回退，证明 `GR4 CineG`、`Classic Chrome`、`M Smooth`、`GR4 CineY`、`Polaroid`、`GR Negative Film` 六套创意外观 100% 字节级无损保留；
  - `run_m3_session_op()` & `cleanup_m3_temps()`：带预算门禁、读回校验、自毁确认与 `finally` 兜底清理的会话编排器。

## 3. 纯离线验证命令

```bash
# 1. 运行 Milestone 3 离线基线、演练包与闪存预算自检
.venv/bin/python guard/m3/tools/m3_host_manager.py --plan-check --verify-live-reverse-delta

# 2. 运行主机管理器与 2026-11-23 真机基线反向差分保留单元测试
.venv/bin/python -m pytest -v guard/m3/tests/test_m3_host_manager.py
```
