# A7C II 六画幅独立注入、冲突排查与无损移除工作流

本文档定义 **Sony α7C II（ILCE-7CM2，固件 `2.01`）Aspect6 六画幅** 从只读采集、自动化冲突预检、离线总装校验到实拍验收与单独移除的完整工程主线，目标是在**不捆绑第三方创意外观、不破坏既有改动**的前提下独立增加六个静态照片画幅。

> [!WARNING]
> **当前验证边界**
> - **离线与 Sony 真核 QEMU**：纯原厂 `2.01`（`stock_201`）、开发机基线（`dev_custom_looks_201`）与第三方非重叠合并（`custom_201`）均已通过主机 73/73 双向 SHA-256 校验与 Sony `4.9.337-scel+` QEMU 多重启回滚测试。
> - **实体机身边界**：纯原厂 `2.01` 与任意第三方 `custom_201` 组合**尚未在独立实体机身上完成物理刷写实拍**，仓库内所有实机写锁默认保持 `False`。未完成本机只读预检与双份备份前，请勿尝试写入相机。

---

## 工作流总览

```text
1. 核对固件 2.01 与机身状态
      │
      ▼
2. Gate 1 只读采集 73 份基线 + 双份交叉校验
      │
      ▼
3. preflight_baseline.py 只读冲突扫描（遇重叠返回退出码 2 阻断）
      │
      ▼
4. build_universal.py 离线总装五层补丁 + ARD1 v2 差分 + 零 SIMD Boot-Guard
      │
      ▼
5. 离线 73/73 双向 SHA-256 与 Sony QEMU 回滚复核
      │
      ▼
6. 实拍验收（12 档原厂 + 18 档新增 + 既有功能回归） / 按需单独移除
```

---

### 1. 核对机身与改动历史

1. 在「设置 → 设置选项 → 版本」确认机型为 `ILCE-7CM2` 且固件为 `2.01`（参见[索尼版本说明](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/202h_version.html)）。
2. 区分机身当前基线类型：
   - **纯原厂 `2.01`（`stock_201`）**：仅用过相机原生菜单或[原厂 6 个自定义外观位置](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/0411B_creative_look.html)，未刷过第三方固件补丁。
   - **含第三方改动的 `2.01`（`custom_201`）**：曾刷入第三方创意外观、滤镜、快门音、菜单或视频功能（如 Open Gate）。记录安装先后顺序，**绝不把“同为 2.01”当成二进制一致**。
3. 若机身已出现黑屏、反复重启、写卡异常或功能丢失，**立即停止一切写入操作**，保持供电并保留现场，先参阅 [SAFETY.md](../SAFETY.md) 与 [workbench/BACKUP.md](../workbench/BACKUP.md#异常处置卡)。

---

### 2. 先采集双份只读基线备份（恢复真源）

恢复目标是**这台相机安装六画幅之前的精确状态**（例如：先装过滤镜，再装六画幅，移除六画幅后应保留滤镜；切勿使用他机备份）。

- **个人照片与菜单设置**：先备份存储卡内容，并用「设置 → 重置/保存设置 → 保存/加载设置 → 保存」导出可保存项（详见[索尼不保存项目说明](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/0601_save_load_settings.html)），也可使用 `workbench/aspect6_backup.py` 做双盘回读核验。
- **固件 73 目标基线**：通过 `guard/gate1/` 只读探针采集双份基线并验证 SHA-256 零差异，存放在被 `.gitignore` 忽略的本地私有目录（严禁提交到 Git 或分享他人）。

---

### 3. 运行只读冲突预检（`preflight_baseline.py`）

将本机 73 份基线目录传入只读预检工具（含第三方改动的机身须同时传入从官方 `2.01` 升级包解出的对照目录）：

```bash
python3 aspect6/tools/preflight_baseline.py \
  --baseline-dir <owner_backup_dir> \
  --official-dir <official_201_dir> \
  --json-out out/preflight_report.json \
  --md-out out/preflight_report.md
```

预检工具自动校验：
- `appFw.so` 45 处 Hook 原字节、Leaf 33、选项表、ELF PHDR[0..5] 与 4 条 `.rela.dyn`；
- `cpapp-b.bin` 14 处 Thumb-2 Hook 原字节、MMU 入口及 3 处代码洞净空；
- `av-cam.bin`、`libmpr.so`、`bootin.elf` 完整性；
- `image_00_32_IPSX.uxc` 图标槽位 `7808..7825` 与 68 份 `string_*.uxc` 槽位 `998..1003` 是否全部空闲。

**判定结果**：
- `stock_201` / `dev_custom_looks_201` / `compatible_custom_201`（退出码 `0`）：零冲突，允许进入离线总装。
- `conflict_blocked`（退出码 `2`）：存在 Hook、代码洞或资源槽位重叠，报告会精确列出冲突偏移与槽位，**必须停止并转人工适配**。

---

### 4. 一键离线总装与双向可逆验证（`build_universal.py`）

```bash
python3 aspect6/tools/build_universal.py \
  --baseline-dir <owner_backup_dir> \
  --out-dir out/universal_build \
  --profile auto \
  [--official-dir <official_201_dir>]
```

总装产物自动通过以下硬门禁才报告 `PASS`：
- **73/73 双向 SHA-256 闭环**：主机上对全部 73 份原始文件执行前向 ARD1 后 100% 命中目标哈希，再执行逆向 `rollback.ard1` 后 100% 逐字节复原；
- **第三方改动零损伤**：对 `custom_201` / `dev_custom_looks_201` 自动校验 AP/CP 全部既有差异区间在前向和回滚后均 100% 保留；
- **写预算与守卫校验**：最坏逻辑写入 `< 1 MiB`，`aspect_tx_shim.elf` 体积 `<= 32 KiB`、`0` 条 SIMD 与 ARMv8.1+ 指令，并与当次 `tx_generation` 哈希绑定。

---

### 5. 实拍验收清单（全画幅单张 JPEG）

验证时请使用固定机位与统一曝光条件，**必须以拍摄菜单实际选择的纵横比与直出原片为准**（区分原厂 [构图标记](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/231h_marker_display_still.html) 与 [机内回放裁切](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/201h_crop.html)）：

| 验收维度 | 预期标准 |
| :--- | :--- |
| 原厂 4 档（`3:2 / 4:3 / 16:9 / 1:1`） | L / M / S 共 12 档符合[索尼官方尺寸表](https://helpguide.sony.net/ilc/2360/v1/zh-cn/contents/0404M_jpeg_image_size.html) |
| 新增 6 档（`17:6 / 65:24 / 5:4 / 7:6 / 21:9 / 2.35:1`） | 逐一核对下表 18 档像素尺寸；特别注意 `21:9` 与 `2.35:1` 仅差 16 px 高度，确认无对调 |
| 取景与回放 | EVF/LCD 实时遮罩边界、Fn/菜单图标、68 国标签、自动检视、放大回放及 EXIF 尺寸一致 |
| 日常与既有功能 | 镜头识别、AF、RAW、连拍、休眠唤醒（WBI）、冷重启正常，原有第三方功能完好 |

| 画幅 | L | M | S |
| :--- | ---: | ---: | ---: |
| `17:6` | `7008×2472` | `4608×1624` | `3504×1240` |
| `65:24` | `7008×2584` | `4608×1704` | `3504×1296` |
| `5:4` | `5840×4672` | `3840×3072` | `2928×2336` |
| `7:6` | `5456×4672` | `3584×3072` | `2720×2336` |
| `21:9` | `7008×3000` | `4608×1976` | `3504×1504` |
| `2.35:1` | `7008×2984` | `4608×1960` | `3504×1488` |

可使用 [workbench/index.html](../workbench/index.html) 的「直出复核」页与 [workbench/FIELD-CHECK.md](../workbench/FIELD-CHECK.md) 辅助核对 12 + 18 档尺寸。

---

### 6. 按需单独移除与异常回退

- **正常单独移除**：通过当次事务生成的同代 `rollback.ard1` 逆向差分（仅 `16,028 B`）按 73 目标逐字节回退，仅撤销 Aspect6 修改区间，不覆盖早先安装的兼容第三方改动；移除后确认新增 6 档消失、原厂 4 档及既有功能全部正常。
- **启动异常自动回退**：Boot-Guard v2（`guard/src/aspect_tx.c`）在看门狗超时或状态损坏时自动触发全量 73 文件回退并丢弃 WBI 快照硬重启；连续 2 次回退失败后锁定 `TX_HOLD` 并拉起软件 Fastboot（详见 [SAFETY.md](../SAFETY.md)）。
