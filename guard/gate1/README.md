# Sony A7C II (ILCE-7CM2 2.01) Milestone 2 Gate 1 只读探针与活体基线备份手册

本目录提供 **Milestone 2 / Gate 1** 的全套工具，用于在不动相机系统分区的绝对安全前提下：
1. 对当前运行中的相机建立**双份字节级校验的只读活体基线备份**（保留 `2026-11-10` 自定义外观槽位与调色状态）；
2. 通过一次性、自毁脱钩的 `libJit.so` 只读探针（`16,912 B`）采集只读运行时诊断并现场核验核心二进制 SHA-256；
3. 自动比对活体 `cpapp-b.bin` 与全部 `68` 个 `bank 5` 语言字符串 `.uxc`（`*_horizontal.uxc` / `*_vertical.uxc`）相对官方 `2.01` 的差异、空洞占用及 `Q1–Q4` 就绪度。

---

## 一、 强制安全边界与防变砖红线

- **`CAMERA_WRITE_ENABLED = False`**：主机端传输层 `gate1_macos_transport.py` **完全不存在** `cp_write`、`ap_write` 或任意路径写入接口。
- **绝不触碰 `/etc/ld.so.preload`**：写入临时文件前强制先检 `/etc/ld.so.preload` 与 `/tmp/jbusy` 均不存在；否则立即中止。
- **第一条系统调用即自毁**：`gate1_probe.so` 在 `_init()` 首行先执行 `unlinkat(AT_FDCWD, "/tmp/jiritsu/libJit.so", 0)`，随后通过 `clone(SIGCHLD)` 派生脱离主线程的子进程后立刻返回，绝不阻塞 USB 守护进程。
- **严格临时路径白名单与 64 KiB 预算**：仅允许在 `/tmp/jiritsu/` 下操作 `{"libJit.so", "a7c2_gate1.nonce", "a7c2_gate1.report", "a7c2_gate1.tmp"}` 四项临时文件，单会话累计暂存写入上限 `<= 65,536 B`（`64 KiB`）；`finally` 阶段强制清理并读回确认全清。
- **零明文序列号落盘**：机身 `BK4` 序列号 `0x00e70003` 仅以 `hex -> SHA-256` 摘要（`serial_sha256`）形式写入清单与报告，绝不打印或保存原始序列号。

---

## 二、 目录与组件清单

- `include/gate1_probe_abi.h` & `src/gate1_probe_jit.c`：无 `DT_NEEDED`、`-nostdlib` AArch64 只读探针源码（ABI `A7G1R001` + TLV `0x0001..0x0012`）。
- `tools/build_gate1_probe.py` & `build/gate1_probe.so`：探针构建与 ELF 静态审计脚本（产物 `16,912 B <= 32,768 B`）。
- `tools/parse_gate1_report.py`：`A7G1R001` 报告二进制解析器、CRC-32 / Nonce 校验器与 Markdown 渲染器。
- `tools/gate1_macos_transport.py`：macOS IORegistry / `diskutil unmountDisk` 非强行卸载、`libusb` 接管、`054c:0e8a -> 054c:0336` Senser 只读通道与 Gate 1 临时区白名单封装。
- `tools/analyze_live_baseline.py`：`68` 个 `bank 5` 字符串 `.uxc` 交集空槽扫描、`2026-11-10` 槽位差异定位、以及 `cpapp-b.bin` 双空洞（Cave 1 `0xd91..0x20000` / Cave 2 `0x1100b7f..0x1140b80`）重叠审计器。
- `tools/gate1_readonly_probe.py`：Gate 1 主控脚本（`--dry-run` / `--live` / `--cleanup-only`）。
- `tests/test_gate1_probe_qemu.py` & `tests/test_gate1_host_and_analyzer.py`：真实 Sony Linux 4.9.337 QEMU 内核探针测试 + 主机端全流程离线与安全门禁测试。

---

## 三、 上机前纯离线自检（不连接相机）

```bash
# 1. 官方 2.01 68 个 bank-5 UXC 交集与 cpapp-b.bin 双空洞离线基线扫描
.venv/bin/python guard/gate1/tools/analyze_live_baseline.py --official-only

# 2. Gate 1 全流程纯离线预检（零 USB 导入）
.venv/bin/python guard/gate1/tools/gate1_readonly_probe.py --dry-run

# 3. 运行主机与分析器离线测试套件
.venv/bin/python -m pytest -v guard/gate1/tests/test_gate1_host_and_analyzer.py
```

---

## 四、 真机 Gate 1 操作检查清单（Pre-flight Checklist）

连接相机前请逐项确认：
1. **电池与供电**：相机已装入**索尼原厂电池且剩余电量 > 50%**，执行过程中严禁断电、关机或拔线。
2. **固件版本**：相机菜单确认固件为 **Ver. 2.01**（`ILCE-7CM2`）。
3. **SD 卡准备（用于实证 `Q1`）**：如需同时实测 `Q1`（SD 卡双分区可读状态），请保持测试 SD 卡（推荐含 FAT32 + ext2 分区）插在相机卡槽 1 内。
4. **USB 连接方式**：开机后插上 Type-C 线，若屏幕询问连接方式，选择第 2 项 **「影像传输（MSC）」**；**仅连接一台**相机，并关闭 Mac 上的「照片 (Photos)」、「图像捕捉 (Image Capture)」等占用存储卷的应用。
5. **备份目录**：`--output-dir` 与可选 `--second-backup-dir` 必须**尚不存在或为空目录**，且两目录互相独立（不可重叠或嵌套）。
6. **macOS 运行环境**：实机联机需要能正常加载 `pyusb` 与 `libusb`（Homebrew `/opt/homebrew/lib/libusb-1.0.dylib`）。

---

## 五、 真机 Gate 1 执行命令

### 1. 标准 Gate 1 全流程（Phase A 双份只读备份 + Phase B 只读探针 + Phase C 差异分析）
```bash
.venv/bin/python guard/gate1/tools/gate1_readonly_probe.py \
  --live \
  --confirm-battery-over-50 \
  --confirm-firmware 2.01 \
  --output-dir /path/to/gate1_baseline_primary \
  --second-backup-dir /path/to/gate1_baseline_mirror
```

### 2. 纯 Senser 零临时写入备份（跳过 `libJit.so` 探针，相机侧 0 字节暂存写入）
```bash
.venv/bin/python guard/gate1/tools/gate1_readonly_probe.py \
  --live \
  --skip-jit-probe \
  --confirm-battery-over-50 \
  --confirm-firmware 2.01 \
  --output-dir /path/to/gate1_senser_only
```

### 3. 额外强制拉取全部 4 个大二进制（`appFw.so`、`libmpr.so`、`av-cam.bin`、`image_00_32_IPSX.uxc`）
默认情况下仅当探针检测到相机内对应文件的 SHA-256 或大小与官方 `2.01` 不一致时自动回拉；若需要一并留档原版大文件，附加 `--include-large-binaries`。

### 4. 异常中断后单独清理 `/tmp/jiritsu` 残留临时文件
```bash
.venv/bin/python guard/gate1/tools/gate1_readonly_probe.py --cleanup-only
```

---

## 六、 输出产物与后续使用说明

执行完成后，`<output-dir>` 下会生成：
- `original/`（以及 `--second-backup-dir` 下的镜像副本）：
  - `backup.preset.bin`、`backup.saved.bin`
  - `unit-02a40001.bin`、`unit-02a4000d.bin`
  - `setting/Backup.bin`、`setting/development.txt`（若存在）、`setting/mode/dmode`（若存在）
  - `cpapp-b.bin`、`bootin.elf`
  - `uxc/string_*_(horizontal|vertical).uxc`（全部 `68` 个活体语言资源）
  - 若哈希不同于官方 `2.01`（或指定了 `--include-large-binaries`）：对应 `appFw.so`、`libmpr.so`、`av-cam.bin`、`image_00_32_IPSX.uxc`
- `gate1_probe_report.bin`：原始 `A7G1R001` 探针报告二进制证据。
- `gate1_manifest.json`：完整结构化清单（含 `serial_sha256`、`safety_checks`、`Q1–Q4` 实证结论、与 `2026-11-10` 差异定位）。
- `GATE1_PROBE_REPORT.md`：可读性汇总报告（含空间余量、空洞剩余干净区间与空槽避让清单）。

**离线二次分析已采集备份：**
```bash
.venv/bin/python guard/gate1/tools/analyze_live_baseline.py \
  --live-dir /path/to/gate1_baseline_primary/original \
  --json-out /path/to/diff_summary.json
```

> 会话结束时，主机端会调用 `auth.stop()` 并等待相机在 macOS 上恢复 `054c:0e8a`（MSC）身份；若相机屏幕未自动切回普通模式，可安全断开并重新选择「影像传输（MSC）」或正常关机等待存取灯完全熄灭。
