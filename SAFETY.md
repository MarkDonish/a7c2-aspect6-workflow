# A7C II 固件逆向与二改防变砖安全规范（SAFETY）

> [!CAUTION]
> 本文档总结 **Sony ILCE-7CM2（A7C II，固件 2.01）** 在前期只读审计、QEMU 多重启故障演练与实机安全门禁中沉淀出的防变砖铁律与硬件边界。任何人基于本仓库源码进行离线实验或自担风险研究前，必须完整核对以下规则。

---

## 一、 不可逾越的执行红线

1. **严禁修改 `/etc/ld.so.preload`**
   - 相机 `/etc` 所在 `vfat` 分区容量仅 `12 MB`。一旦写入错误预加载路径导致所有动态链接程序启动崩溃，无法通过常规方式清除，会造成**永久性不可恢复变砖**。
   - 所有受控机内只读探测或授权阶段载荷统一通过官方调试加载入口 `/tmp/jiritsu/libJit.so` 执行。

2. **载荷 `_init()` 首指令必须自毁并脱钩**
   - 任何共享库载荷必须在 `_init()` 第一条系统调用执行 `SYS_unlinkat(AT_FDCWD, "/tmp/jiritsu/libJit.so", 0)` 立即删除自身文件；
   - 通过 `clone(SIGCHLD)` 派生独立子进程并在父进程立刻返回，严禁阻塞相机原生 USB 守护进程 `im.elf`。

3. **机内闪存写入严格控制在 `< 1 MiB` (`1,048,576 B`)**
   - 禁止在机身内部 `/setting` 等闪存分区写入整文件备份、镜像转储或大日志。
   - 73 文件变更采用分块手术差分化方案：v2 前向差分有效载荷总计 `76,158 B`（增长 `69,304 B`），逆向回滚包 `rollback_aspect6_offline_v2.ard1` 总文件仅 `16,028 B`（差分载荷 `6,854 B`），双阶段逻辑写入最坏情况保守上界为 `496,366 B`（`484.73 KiB < 1 MiB`）。

4. **先全量双份只读备份，后校验写入；绝不盲信返回码 `0`**
   - 执行任何机身研究前，先通过 `guard/gate1/` 只读采集双份全量基线备份并交叉核验零差异（见 [docs/WORKFLOW_INDEPENDENT.md](docs/WORKFLOW_INDEPENDENT.md) 第 4 节）。
   - 任何涉及文件修改、重挂只读 (`MS_REMOUNT | MS_RDONLY`) 与 `WBI` 快照丢弃（`/sys/power/image_drop='1'`, `/sys/power/image_mode='0'`）的操作，必须实际**读回目标文件内容并比对 SHA-256**，绝不因 `write()` / `close()` 返回 `0` 就认定成功。

5. **强制保留静默安全写锁与受控双确认机制**
   - 仓库内所有宿主机工具、GUI、状态机与构建器的静态实机写入开关硬编码保持关闭（`CAMERA_WRITE_ENABLED = False`、`M3_LIVE_DEVICE_ENABLED = False`、`ASPECT6_LIVE_DEVICE_ENABLED = False`、`live_device_enabled = false`）。
   - v1 `apply`/`stage-apply` 在实机 USB 会话上**永久硬阻断**；v2 通用实机工作流（`inject`/`rollback` 与底层 Gate 2/3）必须同时满足全部 3 项确认（固件 `2.01`、电量 `>50%`、知悉硬件风险）、`--i-understand-hardware-risks`、环境变量 `A7C2_UNLOCK_UNIVERSAL_LIVE=1`、非零 64 位 `A7C2_PINNED_SERIAL_SHA256` 与 `--universal-dir`。
   - `universal_injector.py` 在执行 Gate 1 只读备份前先完成输出/重叠/符号链接校验与 3 份 C 工作库完整性核验，并在非实机与 Gate 1 子进程中剥离实机解锁与序列号环境变量；`export-diagnostics` 仅导出白名单报告并脱敏家目录、摘要与原始序列号字段。
   - **Windows `054C:096F` 恢复说明**：Windows 退出服务模式后若相机停留在 USB `054C:096F` 而未回到普通 `054C:0E8A`，`usb-check` 会返回 `PASS_NEEDS_COLD_REBOOT`；按 **拔 USB → 关机 → 拔电池至少 60 秒 → 装回冷启** 即可恢复普通 MSC。

---

## 二、 Boot-Guard v2 事务早启守卫机制（`guard/src/aspect_tx.c`）

`aspect_tx_shim.elf` 为 AArch64 零依赖 `-nostdlib` 独立早启替代程序（`bootin.elf` 阶段接管原生 `bootin.real.elf` 启动流程），无 FP/SIMD 指令（`0` 条），配合 `AspectGuardState`（`68 B`，魔数 `A6TXS002`，CRC-32 + 整代哈希 `tx_generation`）防止半刷写变砖：

- **流式单遍三向可逆性证明（`3 × 4 KiB` 静态 `.bss`）**：在切入 `TX_APPLYING` 写盘前，使用与 FD 绑定的双 `ARD1` 句柄流式逐块证明 `disk == before_sha256`、`fwd(disk) == after_sha256` 且 `rev(fwd(disk)) == before_sha256`；任一端点代次或内容不匹配则**零目标写盘直接拒绝**。
- **看门狗超时自动回退**：前向写入进入 `TX_TRIAL` 后，若正常界面/系统进程（`im.elf` 等健康条件）未在时限内就位，冷启动自动按 `rollback.ard1` 逐字节复原 73 个文件、恢复 `/usr` 只读并执行 `WBI` 丢弃硬重启。
- **状态丢失 / CRC 损坏零盲目透传（P0-06 收敛）**：当 `GuardState` CRC、版本或代次损坏，或状态文件缺失但检测到脏目标 / 残留 `ARD1` 包时，**禁止透传正常运行**，强制转入恢复流程；Gate 2 v2 C 载荷 (`m3_guard_worker_jit.c`) 在 `state` 缺失时同样拒绝存在孤儿 `rollback.ard1`/`forward.ard1`/`rescue_once` 的卸载请求，且卸载前先以 SHA-256 认证当前 `/usr/bin/bootin.elf`。
- **用户态零 Pre-Linux 写盘与 32 B 加密指纹强绑定**：Gate 3 v2 C 载荷 (`aspect6_apply_worker_jit.c`) 在用户态仅暂存 `forward.ard1`、`rollback.ard1` 与 `68 B` `A6TXS002` 状态，绝不直接改写 `/cp` 或 `/system`（全部 73 目标统一由早启 `aspect_tx_shim.elf` 原子执行）；且 Gate 2 / Gate 3 载荷在写入前均校验请求中的 `tx_generation`、`forward_sha256`、`rollback_sha256` 确实固化在已认证的 `aspect_tx_shim.elf` 内。
- **回退失败硬锁死与软件 Fastboot（P0-05 收敛）**：`run_recovering()` 严格限制 `A6_TX_RETRIES = 2`。第 1 次失败保持 `TX_RECOVERING` 直接重启（绝不放行半恢复系统）；重试耗尽持久化锁定 `TX_HOLD`（`mode = RECOVERY_REQUIRED`, `boot_pending = 1`），并武装 `/setting/sen/smode = "UU"` 拉起软件 Fastboot（`/usr/bin/sen.elf` + `bootin.real.elf dmode=1`）。后续冷启永久保持 `TX_HOLD`。

---

## 三、 第三方功能共存与冲突边界

1. **Pre-Linux 与冷开机加载差异**
   - `/cp/cpapp-b.bin` 与零售冷开机 `/system/av-cam.bin`（`liro.ko` 核验 DDR）属于 **Pre-Linux 载入组件**，无法靠 Linux `MS_BIND` 在首次读取前覆盖，因此 `ARD_ENTRY_REQUIRES_REBOOT` 必须在提交状态后强制硬重启生效。
   - `/usr/lib/appFw.so`、`/usr/lib/libmpr.so` 与 `/usr/share/app/*.uxc` 属于 Linux 用户态组件，受 `/usr` 只读重挂与 `WBI` 休眠快照影响（休眠恢复时必须处理快照状态冻结问题）。

2. **与其它自定义开发并存的自查要求**
   - 开发机原有 **6 组创意外观** 在 `appFw.so`（38 段）、`cpapp-b.bin`（37 段）、`image_00_32_IPSX.uxc`（槽位 `130 / 7838 / 7839`）与 `string_*.uxc`（`0x0200AB2C..0x0200AB31`）存在特定补丁偏移。
   - 若机身已刷过 **Open Gate（如 `vv2` 补丁集）**、**其他 LUT/创意外观**、**自定义快门音** 等二改，两者均可能使用 `cpapp-b.bin` 代码洞或 `appFw.so` 菜单/显示钩子，**直接覆盖会导致代码洞冲突或原有功能丢失**。
   - 必须先使用 `aspect6/tools/preflight_baseline.py` 对本机 73 份备份与官方 `2.01` 提取件做自动化只读冲突预检（凡重叠即以退出码 `2` / `conflict_blocked` 阻断，并生成 `preflight_report.json` 报告具体重叠偏移），再参考 [docs/WORKFLOW_INDEPENDENT.md](docs/WORKFLOW_INDEPENDENT.md) 与 [docs/ADAPTATION.md](docs/ADAPTATION.md)。

---

## 四、 尚未关闭的硬件边界（公开透明声明）

- **P0-01（Linux 启动前掉电撕裂）**：当 `/cp/cpapp-b.bin` 或 `/system/av-cam.bin` 在覆盖过程本身发生物理掉电撕裂导致连 Linux 都无法引导时，软件层早启守卫无法介入。
- **真实 Flash 写放大**：`< 1 MiB` 预算已在逻辑写入账本（`guard/tools/aspect_transaction.py`）与虚拟盘严格核算（`stock_201` 与 `dev_custom_looks_201` 均为 `496,366 B` 逻辑上界），但 VFAT/ext2 目录项与闪存控制器实际物理擦写放大未在真机 eMMC 上测得实证。
- **纯原厂 `2.01`、第三方 `custom_201` 与 Windows 原生联机实机缺口**：纯原厂 `2.01`（`stock_201`）与第三方非重叠合并（`custom_201`）已完成离线全链路构建、73/73 主机双向 SHA-256 核验与 Sony `4.9.337-scel+` 真核 QEMU 全 10 步生命周期验证；Phase 6 通用注入状态机、桌面 GUI 与双确认 v2 门禁已完成 14 套离线/模拟回归测试与三轮独立只读审计（`0 BLOCKER`）。但**尚未在纯原厂实体机身及原生 Windows 宿主机完成物理 USB 刷写与实拍验收**；所有静态实机写锁保持 `False`，v1 `apply`/`stage-apply` 保持永久硬阻断。
