# Aspect6 · Sony A7C II (ILCE-7CM2 2.01) 六画幅固件源码与 M3/v2 防变砖底座

**[防变砖安全红线](SAFETY.md)** · **[独立注入工作流](docs/WORKFLOW_INDEPENDENT.md)** · **[跨机身通用适配路线](docs/ADAPTATION.md)** · **[离线工作台与普通备份助手](workbench/README.md)** · **[MIT 许可](LICENSE)**

本项目公开 **Sony α7C II（ILCE-7CM2，固件 `2.01`）Aspect6 自定义六画幅**（`17:6`、`65:24`、`5:4`、`7:6`、`21:9`、`2.35:1`）五层固件补丁源码、**Gate 1 实机只读全量备份探针**、**Milestone 3 / v2 事务防变砖早启守卫（Boot-Guard）与 `< 1 MiB` 逆向差分一键回滚引擎**，以及位于 `workbench/` 的纯电脑端离线辅助工作台。

---

> [!CAUTION]
> **安全、版权与基线兼容必读（切勿盲刷！）**
>
> 1. **纯源码发布，零原厂二进制**：本仓库**仅包含原创 C / AArch64 / Thumb-2 / ARM 汇编、链接脚本、Python 构建器、离线测试与文档**，不包含任何索尼原厂固件二进制、官方升级包、预编译 `.elf` / `.so` / `.ard1`、私人相机备份或设备序列号。使用者须自备从本人相机合法提取的文件。
> 2. **全部实机写锁默认关闭（`False`）**：`guard/m3/tools/m3_host_manager.py`（`M3_LIVE_DEVICE_ENABLED = False`）、`aspect6/ap/patch/build_ap.py`（`ASPECT6_LIVE_DEVICE_ENABLED = False`）与 `aspect6/config/aspect6_spec.json`（`"live_device_enabled": false`）均默认锁定离线模式，**禁止未授权连接或写入相机**。
> 3. **当前构建基线仅匹配开发机 `2.01`（非纯原厂开箱即用）**：开发机在移植六画幅前已刷入第三方创意外观滤镜，`aspect6/config/aspect6_spec.json` 中校验的活体基线哈希对应该特定基线（并保留既有 6 组自定义创意外观）。**纯原厂 2.01 机身**的 `appFw.so`、`cpapp-b.bin`、`image_00_32_IPSX.uxc` 及 68 份 `string_*.uxc` 哈希不同，构建器会直接校验拒绝而不允许生成错误补丁包。**纯原厂 2.01 独立解耦构建**列为下一阶段开发计划。
> 4. **已刷第三方功能的机主先做冲突自查**：若你的机器刷过创意外观、滤镜、菜单、自定义快门音或视频功能（如 Open Gate），请先阅读 [独立注入工作流](docs/WORKFLOW_INDEPENDENT.md) 与 [防变砖安全规范](SAFETY.md) 排查代码洞/资源槽位冲突，**严禁直接套用他机备份**。
> 5. **未关闭的硬件边界**：Linux 启动前阶段（如 `cpapp-b.bin` / `av-cam.bin` 写入途中）发生物理掉电撕裂能否恢复（P0-01）、真实 eMMC/VFAT/ext2 物理写放大倍率、以及任意第三方功能叠加组合，目前缺乏硬件掉电夹具或跨机实证，刷写与保修风险由使用者自行承担。本项目与 Sony Corporation 无任何隶属关系。

---

## 一、 六画幅规格总表

静态照片纵横比菜单（Leaf 33）保留原厂 `0..3`（`3:2`、`4:3`、`16:9`、`1:1`），新增 `4..9` 共 6 项，覆盖取景框实时遮罩、Fn / 选择菜单图标、68 国语言标签、CP `16×8` 对齐居中裁切、缩略图、自动回看、EXIF SOF0 及相册回放识别：

| ID | 菜单标签 | 精确比例 | AP Alias | CP Wire | String ID（槽位） | 图标 ID（Fn常 / Fn选 / 菜单小，槽位） | L (`7008×4672`) | M (`4608×3072`) | S (`3504×2336`) | SCN (`1616×1080`) |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| `4` | **`17:6`** | `17/6` | `5632` | `5` | `0x0200A3E6` (`998`) | `0x1E80 / 0x1E86 / 0x1E8C` (`7808 / 7814 / 7820`) | `7008×2472` | `4608×1624` | `3504×1240` | `1616×568` |
| `5` | **`65:24`** | `65/24` | `5633` | `6` | `0x0200A3E7` (`999`) | `0x1E81 / 0x1E87 / 0x1E8D` (`7809 / 7815 / 7821`) | `7008×2584` | `4608×1704` | `3504×1296` | `1616×600` |
| `6` | **`5:4`** | `5/4` | `5634` | `7` | `0x0200A3E8` (`1000`) | `0x1E82 / 0x1E88 / 0x1E8E` (`7810 / 7816 / 7822`) | `5840×4672` | `3840×3072` | `2928×2336` | `1344×1080` |
| `7` | **`7:6`** | `7/6` | `5635` | `8` | `0x0200A3E9` (`1001`) | `0x1E83 / 0x1E89 / 0x1E8F` (`7811 / 7817 / 7823`) | `5456×4672` | `3584×3072` | `2720×2336` | `1264×1080` |
| `8` | **`21:9`** | `7/3` | `5636` | `9` | `0x0200A3EA` (`1002`) | `0x1E84 / 0x1E8A / 0x1E90` (`7812 / 7818 / 7824`) | `7008×3000` | `4608×1976` | `3504×1504` | `1616×696` |
| `9` | **`2.35:1`** | `47/20` | `5637` | `10` | `0x0200A3EB` (`1003`) | `0x1E85 / 0x1E8B / 0x1E91` (`7813 / 7819 / 7825`) | `7008×2984` | `4608×1960` | `3504×1488` | `1616×688` |

> 自定义选择独立持久化在 `/setting/custom_aspect_v2.dat`（16 字节，magic `0x32505243` `"CRP2"`，`schema=2`，`id=4..9`，`~id` 校验）；向原厂 RAW/AF/设置路径保持映射为 `3:2`（`0` / alias `126`）。

---

## 二、 仓库目录架构总览

```text
.
├── SAFETY.md                     # 防变砖核心红线、v2 事务机制作与硬件边界清单
├── docs/
│   ├── WORKFLOW_INDEPENDENT.md   # 六画幅独立注入与单独移除工作流（冲突自查与验收标准）
│   └── ADAPTATION.md             # 面向更多 A7C II 机主的分流与适配路线图
├── aspect6/                      # Aspect6 五层固件源码与离线打包校验工具
│   ├── config/                   # aspect6_spec.json 规格真源 + offline_paths.py 离线输出护栏
│   ├── ap/                       # appFw.so 补丁：45 个 AArch64 Hook（菜单/状态/遮罩/自动回看/相册适配）
│   ├── cp/                       # cpapp-b.bin 补丁：14 个 Thumb-2 Hook + ARM MMU 包装（16x8 裁切/JPEG/HEIF/缩略图）
│   ├── avcam/                    # av-cam.bin 补丁：缩略图比例与传感器帧尺寸重同步
│   ├── mpr/                      # libmpr.so 补丁：SOF0 EXIF 写入修正 + 18 组回放布局识别
│   ├── resources/                # 零偏移 donor 迁移插槽：18 枚 RGBA4444 LZ4K 图标 + 68 份语言库扩槽
│   ├── integration/              # 73 文件总装、v2 差分打包与 Sony 4.9.337-scel+ QEMU 持久化多重启测试
│   └── applier/                  # Gate 3 机内 JIT 差分写入器（_init 自毁 + clone 脱钩）与宿主机编排
├── guard/                        # M3 & v2 防变砖早启守卫（Boot-Guard）与备份探测套件
│   ├── src/ & include/           # 零依赖 AArch64 v2 事务守卫 aspect_tx.c + v1 兼容 bootin_shim.c
│   ├── tools/                    # ARD1 差分引擎、aspect_transaction.py v2 状态/账本工具、QEMU 驱动
│   ├── tests/                    # ARD1 单测、ARM64 沙箱测试、aspect_tx v2 73 端点故障注入与 Sony QEMU 测试
│   ├── gate1/                    # Gate 1 实机只读全量备份探针（只读采样与基线分析）
│   └── m3/                       # Gate 2 / M3 安装器、64 B 无害自救演练与对称卸载编排
├── scripts/                      # 索尼官方升级包解包、只读启动入口与模块读取时序审计脚本
└── workbench/                    # 纯电脑端离线工具与网页工作台（JPEG 构图预览、官方网格线生成、双份普通文件备份）
```

---

## 三、 离线环境与开发验证

### 1. 基础环境依赖
- **纯源码单测 / 网页工作台**：Python `3.10+`（推荐 `3.12`）、Node.js `20+`（运行 `workbench/` 测试与打包）
- **固件构建、Unicorn 仿真与 Sony 内核 QEMU 演练**：额外需要 `ziglang`、`unicorn`、`capstone`、`pyelftools`、`Pillow`、`pytest`，以及宿主机 `qemu-system-aarch64` 与 `dtc`

### 2. 无需相机与原厂二进制的纯源码检查

```bash
# 1) 电脑端工作台与文件助手单测（JS + Python）
node --test workbench/test.cjs
python3 -IB -m unittest discover -s workbench -p test_backup.py

# 2) 不依赖 Sony 固件二进制的纯源码单测（需要 pytest）
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider \
  guard/tests/test_ard_tool.py \
  guard/tests/test_arm64_sandbox_paths.py \
  aspect6/applier/tests/test_transaction_admission.py \
  scripts/test_firmware_inputs.py
```

### 3. 自备提取基线后的离线构建链路

从本人相机通过只读方式提取基线文件并放入被 `.gitignore` 忽略的本地私有目录（`backups/`、`extracted/`）后，依次运行纯离线构建（默认全部写锁保持 `False`）：

```bash
python3 aspect6/resources/build_resources.py
python3 aspect6/avcam/build_avcam.py
python3 aspect6/mpr/build_mpr.py
python3 aspect6/cp/patch/build_cp.py
python3 aspect6/ap/re/scan_ap_anchors.py
python3 aspect6/ap/patch/build_ap.py
python3 aspect6/integration/build_aspect6_all.py
python3 guard/tools/build_shim.py
python3 guard/tools/build_aspect_tx_shim.py
```

> 若在个人隔离环境中对接 Gate 1 核验后的本人机身，需通过环境变量 `A7C2_PINNED_SERIAL_SHA256` 传入本机序列号的 SHA-256 摘要（仓库内默认置零，不绑定任何个人相机身份）。

---

## 四、 开源许可

本项目以 [MIT 许可证](LICENSE) 发布（`workbench/` 中的机主辅助工具沿用相同许可）。仓库不分发任何 Sony 专有固件或第三方商业滤镜资源；文中提及的产品名称、固件说明链接及商标归各自权利人所有。
