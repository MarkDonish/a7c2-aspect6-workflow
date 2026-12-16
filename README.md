# Aspect6 · Sony α7C II (ILCE-7CM2 2.01) 原生六画幅固件源码与防变砖工作流

> 为 **Sony α7C II（ILCE-7CM2，固件 `2.01`）** 静态照片系统原生扩展 **`17:6`、`65:24`、`5:4`、`7:6`、`21:9`、`2.35:1`** 六档自定义纵横比——贯通取景遮罩、机内菜单、68 国语言、18 枚 UI 图标、CP 16×8 居中裁切、EXIF 与回放，并配套 **Gate 1 只读备份探针**、**多基线冲突预检与通用构建器**、**M3/v2 早启防变砖守卫（Boot-Guard）** 及 **`< 1 MiB` 逆向差分一键回滚引擎**。

**[防变砖安全红线](SAFETY.md)** · **[macOS 使用指南](launchers/macos/README-macOS.md)** · **[Windows 使用指南](launchers/windows/README-Windows.md)** · **[独立注入工作流](docs/WORKFLOW_INDEPENDENT.md)** · **[跨机身适配路线](docs/ADAPTATION.md)** · **[电脑端工作台](workbench/README.md)** · **[MIT 许可](LICENSE)**

---

## 项目定位与当前状态

本仓库面向熟悉嵌入式与相机固件研究的开发者，**仅公开原创源码、离线构建/验证工具与工程文档**，不分发任何 Sony 原厂固件二进制、官方升级包、预编译补丁或私人相机备份。所有实机写入开关在仓库中**默认硬锁定为关闭（`False`）**。

| 模块 / 基线 | 支持范围 | 当前验证状态 | 关键指标 / 边界说明 |
| :--- | :--- | :--- | :--- |
| **五层固件源码** (`aspect6/`) | AP (`appFw.so`) · CP (`cpapp-b.bin`) · AVCAM (`av-cam.bin`) · MPR (`libmpr.so`) · UI 资源 (69 UXC) | 离线构建 + Unicorn + QEMU 通过 | 原生保留 `3:2 / 4:3 / 16:9 / 1:1`，新增 `4..9` 六档并持久化至 `/setting/custom_aspect_v2.dat` |
| **纯原厂 `2.01`** (`stock_201`) | 无任何第三方滤镜/改动的纯原厂机身 | **离线 73/73 + Sony 真核 QEMU 通过**（尚未纯原厂实体机刷写） | 零第三方依赖，AP 45/45 Hook、CP 14/14 Hook + 3 处代码洞全净空，68 国语言与 3,511 图标零冲突 |
| **开发机 `2.01`** (`dev_custom_looks_201`) | 含既有 6 组自定义创意外观的开发机基线 | **离线 73/73 + Sony 真核 QEMU 通过** | 100% 向后兼容，逐字节保留全部 6 组既有创意外观 |
| **其他第三方 `2.01`** (`custom_201`) | 已刷第三方功能（滤镜/快门音等）的 `2.01` 机身 | **只读冲突预检 + 离线合并通过**（尚未跨机实测） | 需同时提供官方 `2.01` 对照；任一 Hook/代码洞/槽位重叠即退出码 `2` 阻断，无冲突时双方向逐字节保留原改动 |
| **M3/v2 防变砖底座与 Gate 2/3** (`guard/` · `aspect6/applier/`) | 零依赖 AArch64 v2 守卫 `aspect_tx_shim.elf` + v2 双向 C 载荷 (`m3_guard_worker.so` / `aspect6_apply_worker.so`) | **Sony `4.9.337-scel+` 真核 QEMU 纯原厂 10 步全生命周期通过** | `aspect_tx_shim.elf` `25,584 B`（0 SIMD）；Gate 2/3 C 载荷强校验 32 B 代次与包体指纹、用户态零 Pre-Linux 写盘，最坏逻辑写 `< 1 MiB` |
| **macOS & Windows 通用桌面工作流** (`aspect6/tools/a7c2_gui.py` · `universal_injector.py` · `a7c2_workflow.py` · `launchers/`) | 5 标签页桌面 GUI（Tkinter）+ 断点续跑 `inject`/`rollback` 状态机 + `prepare-workers` 本地编译 + 只读 `usb-check` + 脱敏诊断导出 + macOS/Windows 启动套件 | **14 套离线与模拟测试全通过（`342` 项 + 无 PIN `118` 项）+ 三轮独立只读审计 `0 BLOCKER`**（原生 Windows 与纯原厂实体机尚未实测） | 自动发现 `.vendor/Sony-PMCA-RE`、缺失工作库本地 `ziglang` 自动编译；所有静态写锁永久 `False`，实机 v2 需显式双确认；Windows 遇 `054C:096F` 需拔电池冷启 `>= 60 s` |
| **电脑端工作台** (`workbench/`) | 浏览器 JPEG 构图预览/裁切、官方 630×420 自定义网格线、普通文件双份备份 | **JS + Python 合成单测全通过** | 纯本机运行，不连接相机，适合无风险体验构图与验收实拍原片 |

> [!CAUTION]
> **切勿盲刷，先看边界：**
> 1. **零原厂文件、静态写锁永久关闭**：仓库内 `CAMERA_WRITE_ENABLED = False`、`M3_LIVE_DEVICE_ENABLED = False`、`ASPECT6_LIVE_DEVICE_ENABLED = False`、`"live_device_enabled": false` 全部默认关闭，禁止未授权枚举或写入实体相机；v1 `apply`/`stage-apply` 永久阻断，v2 实机命令须同时显式传入 `--live`、`--confirm-battery-over-50`、`--confirm-firmware 2.01`、`--i-understand-hardware-risks`、`A7C2_UNLOCK_UNIVERSAL_LIVE=1`、非零 64 位 `A7C2_PINNED_SERIAL_SHA256` 与 `--universal-dir`。
> 2. **未关闭的物理硬件边界**：Linux 启动前阶段（覆盖 `cpapp-b.bin` / `av-cam.bin` 途中）发生物理掉电撕裂的恢复能力（P0-01）、真实 eMMC/VFAT/ext2 物理擦写放大倍率，以及纯原厂 `2.01` 实体机身物理刷写实拍，目前均缺少硬件夹具或跨机实证，风险由使用者自行承担。本项目与 Sony Corporation 无任何隶属关系。

---

## 一、 六画幅规格总表

静态照片纵横比菜单（Leaf 33）完整保留原厂 `0..3`（`3:2`、`4:3`、`16:9`、`1:1`），扩展 `4..9` 六档自定义比例。自定义状态独立存放在 `/setting/custom_aspect_v2.dat`（16 字节，magic `0x32505243` `"CRP2"`，`schema=2`，`~id` 校验），面向原厂 RAW / AF / 设置通道保持安全回退为 `3:2`（`0` / alias `126`）。

| ID | 标签 | 精确比例 | AP Alias | CP Wire | String ID（槽位） | 图标 ID（Fn常 / Fn选 / 菜单小，槽位） | L (`7008×4672`) | M (`4608×3072`) | S (`3504×2336`) | SCN (`1616×1080`) |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| `4` | **`17:6`** | `17/6` | `5632` | `5` | `0x0200A3E6` (`998`) | `0x1E80 / 0x1E86 / 0x1E8C` (`7808 / 7814 / 7820`) | `7008×2472` | `4608×1624` | `3504×1240` | `1616×568` |
| `5` | **`65:24`** | `65/24` | `5633` | `6` | `0x0200A3E7` (`999`) | `0x1E81 / 0x1E87 / 0x1E8D` (`7809 / 7815 / 7821`) | `7008×2584` | `4608×1704` | `3504×1296` | `1616×600` |
| `6` | **`5:4`** | `5/4` | `5634` | `7` | `0x0200A3E8` (`1000`) | `0x1E82 / 0x1E88 / 0x1E8E` (`7810 / 7816 / 7822`) | `5840×4672` | `3840×3072` | `2928×2336` | `1344×1080` |
| `7` | **`7:6`** | `7/6` | `5635` | `8` | `0x0200A3E9` (`1001`) | `0x1E83 / 0x1E89 / 0x1E8F` (`7811 / 7817 / 7823`) | `5456×4672` | `3584×3072` | `2720×2336` | `1264×1080` |
| `8` | **`21:9`** | `7/3` | `5636` | `9` | `0x0200A3EA` (`1002`) | `0x1E84 / 0x1E8A / 0x1E90` (`7812 / 7818 / 7824`) | `7008×3000` | `4608×1976` | `3504×1504` | `1616×696` |
| `9` | **`2.35:1`** | `47/20` | `5637` | `10` | `0x0200A3EB` (`1003`) | `0x1E85 / 0x1E8B / 0x1E91` (`7813 / 7819 / 7825`) | `7008×2984` | `4608×1960` | `3504×1488` | `1616×688` |

---

## 二、 通用跨平台工作流（macOS & Windows 开箱入口）

仓库提供 **5 标签页桌面图形界面（`aspect6/tools/a7c2_gui.py`）**、**可断点续跑的通用注入/回滚状态机（`aspect6/tools/universal_injector.py`）**、统一跨平台入口 **`aspect6/tools/a7c2_workflow.py`** 以及 **macOS** / **Windows** 专用启动套件：

- **macOS 用户**：安装依赖 `./launchers/macos/install-deps-macos.sh`（可加 `--with-pmca` 自动拉取可选 `.vendor/Sony-PMCA-RE`），双击 [a7c2-workflow.command](launchers/macos/a7c2-workflow.command) 或运行 `./launchers/macos/a7c2-workflow.sh`（选 `1` 启动桌面 GUI，详见 [macOS 使用指南](launchers/macos/README-macOS.md)）。
- **Windows 10/11 用户**：在 PowerShell 运行 `.\launchers\windows\install-deps-windows.ps1`（可加 `-WithPmca`），双击 [a7c2-workflow.bat](launchers/windows/a7c2-workflow.bat) 或运行 `.\launchers\windows\a7c2-workflow.ps1`（选 `1` 启动桌面 GUI；若退出服务模式后停留在 USB `054C:096F`，按 **拔 USB → 关机 → 拔电池至少 60 秒 → 装回冷启** 恢复 `054C:0E8A`，详见 [Windows 使用指南](launchers/windows/README-Windows.md)）。

从本人相机以只读方式采集完整 73 份基线文件（存放于 `.gitignore` 忽略的私有目录，如 `backups/<my_camera>/original`）后，可直接使用 GUI 或以下命令完成工作库编译、只读 USB 稳定性检测、多重启断点续跑演练与脱敏诊断导出：

```bash
# 0) 跨平台离线环境体检与桌面 GUI（零 USB 枚举；自动发现 .vendor/Sony-PMCA-RE）
python3 aspect6/tools/a7c2_workflow.py doctor
python3 aspect6/tools/a7c2_workflow.py gui

# 1) 校验或在新克隆上使用本地 ziglang 自动编译 3 份 AArch64 C 工作库（--force 强制重建）
python3 aspect6/tools/a7c2_workflow.py prepare-workers

# 2) 多轮只读 USB SHA-256 稳定性检测（默认离线计划，联机只读需显式加 --live）
python3 aspect6/tools/a7c2_workflow.py usb-check --rounds 3 --max-read-seconds 20

# 3) 端到端通用注入向导 / 断点续跑（默认离线演练；仅校验与构建，不连相机）
python3 aspect6/tools/a7c2_workflow.py inject --session-dir out/session_01 --baseline-dir <owner_backup_dir> --profile auto

# 4) 查看断点状态、离线回滚预演与导出脱敏诊断 ZIP
python3 aspect6/tools/a7c2_workflow.py status --session-dir out/session_01
python3 aspect6/tools/a7c2_workflow.py rollback --session-dir out/session_01 --baseline-dir <owner_backup_dir>
python3 aspect6/tools/a7c2_workflow.py export-diagnostics --session-dir out/session_01 --out-zip out/diagnostics.zip
```

> **受控实机 v2 双确认契约**：GUI 的「注入」与「回滚」页均提供 3 项默认不勾选的确认框（固件 `2.01`、电量 `>50%`、理解硬件风险）及默认选中「否」的二次警告弹窗；CLI 调用实机 v2 `inject`/`rollback` 时同样需要同时设置 `A7C2_UNLOCK_UNIVERSAL_LIVE=1`、非零 64 位 `A7C2_PINNED_SERIAL_SHA256` 并显式传入 `--live --confirm-battery-over-50 --confirm-firmware 2.01 --i-understand-hardware-risks`。完整流程在冷启中断点安全暂停（支持 `universal_build` / `gate2_install_pending` 崩溃恢复），重新运行同一命令即可续跑。

如需单独调用各底层阶段：

```bash
python3 aspect6/tools/a7c2_workflow.py backup --dry-run --full-73
python3 aspect6/tools/a7c2_workflow.py preflight --baseline-dir <owner_backup_dir> --official-dir <official_201_dir> --json-out out/preflight_report.json --md-out out/preflight_report.md
python3 aspect6/tools/a7c2_workflow.py build --baseline-dir <owner_backup_dir> --out-dir out/universal_build --profile auto [--official-dir <official_201_dir>]
python3 aspect6/tools/a7c2_workflow.py guard --dry-run --universal-dir out/universal_build
python3 aspect6/tools/a7c2_workflow.py apply --dry-run --universal-dir out/universal_build --baseline-dir <owner_backup_dir>
```

**`build_universal.py` 自动执行完整流水线：**
1. 调用 `preflight_baseline.py` 校验 73 份目标完整性与冲突，遇 `conflict_blocked` 立即终止且零产出；
2. 参数化驱动 `resources`、`ap`、`cp`、`avcam`、`mpr` 五层构建；
3. 组装 73 端点 v2 事务前向包（ARD1/AFD1）与逆向回滚包（ARD1），核验主机前向 `73/73` + 回滚 `73/73` SHA-256 全一致与 `< 1 MiB` 逻辑写预算；
4. 编译并与当前 `tx_generation` 强绑定的零 SIMD AArch64 `aspect_tx_shim.elf`，供 Gate 2/3 v2 载荷加密校验。

<details>
<summary>查看纯原厂 <code>stock_201</code> 已验证离线指纹与分步构建命令</summary>

**纯原厂 `stock_201` 离线实证指纹（Sony `4.9.337-scel+` 真核 QEMU 端到端通过）：**
- `tx_generation`：`77178422efc37dd6388323837f5440334c6ba9b5718260616cf78e6d7b7fcd27`
- 前向 ARD1：`86,452 B` · 回滚 ARD1：`16,028 B` · 前向 AFD1：`89,372 B`
- 最坏逻辑写入上界：`496,366 B`（`484.73 KiB < 1 MiB`）
- `aspect_tx_shim.elf`：`25,584 B`（`0` SIMD、`0` ARMv8.1+），SHA-256 `1c3fe112d31f33289d31500396f8a11dc211ff50c3b77aba85582003f7054048`
- QEMU 场景：73/73 前向落地、看门狗超时自动回滚（73/73 复原）、P0-06 GuardState 损坏强制回滚（73/73 复原）

**分步调试单层构建器：**
```bash
python3 aspect6/resources/build_resources.py --profile stock_201 --baseline-dir <owner_backup_dir> --out-dir out/resources
python3 aspect6/avcam/build_avcam.py --baseline-dir <owner_backup_dir> --out-dir out/avcam
python3 aspect6/mpr/build_mpr.py --baseline-dir <owner_backup_dir> --out-dir out/mpr
python3 aspect6/cp/patch/build_cp.py --profile stock_201 --baseline-dir <owner_backup_dir> --out-dir out/cp
python3 aspect6/ap/patch/build_ap.py --profile stock_201 --baseline-dir <owner_backup_dir> --out-dir out/ap
python3 aspect6/integration/build_aspect6_all.py --profile stock_201 --baseline-dir <owner_backup_dir> --out-dir out/bundle
python3 guard/tools/build_aspect_tx_shim.py
```

</details>

---

## 三、 仓库目录结构

```text
.
├── SAFETY.md                     # 防变砖核心红线、Boot-Guard v2 机制与硬件边界声明
├── docs/
│   ├── WORKFLOW_INDEPENDENT.md   # 独立注入、自动化冲突排查与无损移除工作流
│   └── ADAPTATION.md             # 跨机身 Profile 适配现状与多机验证路线
├── aspect6/                      # 五层固件源码、通用预检与总装套件
│   ├── config/                   # aspect6_spec.json 规格真源 + offline_paths.py 护栏
│   ├── tools/                    # 桌面 GUI (a7c2_gui.py) + 断点状态机 (universal_injector.py) + CLI (a7c2_workflow.py) + 预检/构建器
│   ├── ap/                       # appFw.so：45 个 AArch64 Hook（菜单/状态/遮罩/自动回看/相册）
│   ├── cp/                       # cpapp-b.bin：14 个 Thumb-2 Hook + ARM MMU 包装（16×8 裁切/JPEG/HEIF/缩略图）
│   ├── avcam/                    # av-cam.bin：缩略图比例与传感器帧尺寸重同步
│   ├── mpr/                      # libmpr.so：EXIF SOF0 修正 + 18 组回放布局识别
│   ├── resources/                # 零偏移 donor 迁移：18 枚 RGBA4444 LZ4K 图标 + 68 国语言扩槽
│   ├── integration/              # 73 文件总装、v2 差分打包与 Sony 4.9.337-scel+ QEMU 多重启套件
│   └── applier/                  # Gate 3 v1/v2 机内 JIT 载荷（_init 自毁 + 32 B 指纹绑定）与通用宿主机编排
├── guard/                        # M3 & v2 防变砖早启守卫（Boot-Guard）与跨平台只读备份探针
│   ├── src/ & include/           # 零依赖 AArch64 v2 事务守卫 aspect_tx.c + v1 兼容 bootin_shim.c
│   ├── tools/                    # 跨平台 ARD1 差分引擎、aspect_transaction.py 账本工具、QEMU 驱动
│   ├── tests/                    # ARD1、ARM64 沙箱、73 端点故障注入与 Sony QEMU 验证
│   ├── gate1/                    # Gate 1 跨平台 (macOS/Windows) USB/MSC 传输层与全 73 文件只读备份探针
│   └── m3/                       # Gate 2 v1/v2 守卫安装器、卸载校验与宿主机编排
├── launchers/                    # 开箱启动与依赖安装套件
│   ├── macos/                    # a7c2-workflow.command / .sh + install-deps-macos.sh + README-macOS.md
│   └── windows/                  # a7c2-workflow.bat / .ps1 + install-deps-windows.ps1 + README-Windows.md
├── scripts/                      # Sony 官方升级包跨平台解包与只读启动时序审计脚本
└── workbench/                    # 电脑端辅助工具（JPEG 构图预览/裁切、官方自定义网格线、双份文件备份）
```

---

## 四、 环境依赖与快速复测

- **纯源码与工作台单测**：Python `3.10+`（推荐 `3.12`）、Node.js `20+`
- **固件构建、Unicorn 仿真与 Sony 内核 QEMU 演练**：额外需要 `ziglang`、`unicorn`、`capstone`、`pyelftools`、`Pillow`、`pytest`，以及宿主机 `qemu-system-aarch64` 与 `dtc`

无需相机或原厂固件文件，即可直接运行以下离线回归：

```bash
# 1) 电脑端工作台与文件助手单测（JS + Python）
node --test workbench/test.cjs
python3 -IB -m unittest discover -s workbench -p test_backup.py

# 2) 不依赖 Sony 固件二进制的纯源码单测
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider \
  guard/tests/test_ard_tool.py \
  guard/tests/test_arm64_sandbox_paths.py \
  aspect6/applier/tests/test_transaction_admission.py \
  scripts/test_firmware_inputs.py \
  aspect6/tools/test_a7c2_gui_and_launchers.py
```

> 若在个人隔离环境中对接 Gate 1 核验后的本人机身，需通过环境变量 `A7C2_PINNED_SERIAL_SHA256` 传入本机序列号的 SHA-256 摘要（仓库默认置零，不绑定任何个人相机身份）。

---

## 五、 开源许可

本项目基于 [MIT 许可证](LICENSE) 开源。仓库不含任何 Sony 专有固件、付费许可或第三方商业滤镜资源；文中涉及的产品名称、官方帮助链接及商标归各自权利人所有。
