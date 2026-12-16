# Sony A7C II · Windows 10/11 桌面工作流

适用机型为 ILCE-7CM2，固件 2.01。**请保持相机断开。Windows 实机 USB 尚未进行物理硬件测试。** 本版支持离线体检、备份校验、注入和回滚预演、断点记录及诊断导出。

## 安装与启动

在包含 `aspect6` 和 `launchers` 的项目根目录打开 PowerShell。请使用 Python 3.11+，建议 3.12。安装 Python 时勾选 Tcl/Tk 组件。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\launchers\windows\install-deps-windows.ps1"
$wf = '.\launchers\windows\a7c2-workflow.bat'
& $wf doctor
& $wf gui
```

- 安装器用 `py -3` 或 `python` 创建项目 `.venv`，核对 `libusb-package` 内的 `libusb-1.0.dll`。先检查 3 份 C 工作库、构建清单和 ELF，缺失时自动调用 `prepare-workers` 用本地 `ziglang` 编译。GUI 的「环境与驱动」页也提供「强制重建工作库」按钮。
- 可在安装命令末尾加 `-WithPmca`，用 Git 下载可选的 Sony-PMCA-RE（MIT）至 `.vendor\Sony-PMCA-RE`。没有 Git 时显示手动命令。已有的 `A7C2_PMCA_PATH` 优先。`-UpgradePip` 可单独选用。
- 离线安装时省略下载选项，先设置 `$env:PIP_NO_INDEX = '1'` 和 `$env:PIP_FIND_LINKS = Join-Path $PWD 'wheels'`，并备齐本机匹配的 wheel。安装器不更改系统驱动或持久执行策略。
- 双击 `launchers\windows\a7c2-workflow.bat`，选 **1** 打开桌面窗口。仅查看模块状态时，设置 `$env:PYTHONDONTWRITEBYTECODE = '1'`，运行 `& '.\.venv\Scripts\python.exe' -B aspect6/tools/a7c2_gui.py --check`。`tk_available` 仅表示可找到 Tk 模块。

## 桌面操作

1. **环境与驱动**　运行环境体检、校验工作库和 USB 离线演练。`usb-check` 显示检测计划，默认 3 轮，每次读取上限 20 秒，不枚举 USB。
2. **一键通用注入（断点续跑）**　新建独立会话目录，与原备份分开。基线选择已有完整备份的 `original` 目录，优先用 `auto` 自动识别 `stock_201`、`dev_custom_looks_201` 或 `custom_201`。自定义备份可指定官方 2.01 参考目录。预演不生成第二份备份。
3. **注入离线演练 / 续跑**　没有备份时会停在等待基线。续跑时选择原会话，点“查看断点”，重新指定外部基线。遇到 `conflict_blocked` 请先核对预检报告。完整预演应核对正向和回退各 73/73。
4. **一键无损回滚与卸载**　沿用会话和基线，点“回滚与卸载预演”。仅检查回滚产物。两页的实机双确认复选框默认全部不勾选，仅在全部勾选且二次弹窗确认后才触发实机命令。
5. **日志与诊断导出**　选择会话后另存 ZIP，分享前复核内容。清空日志不会删除会话。**电脑端工作台** 提供网页和文件备份助手，需发布包内含 `workbench\`。

## PowerShell 预演

将示例路径换成本地位置，每步成功后再继续。外部基线在续跑时需再次传入。可给 `inject` 追加 `--second-backup-dir` 和 `--official-dir` 及对应路径。

```powershell
$wf = '.\launchers\windows\a7c2-workflow.bat'
$session = '.\会话 01'
$base = '.\本机备份\original'
& $wf doctor --json
& $wf prepare-workers
& $wf usb-check --rounds 3 --max-read-seconds 20
& $wf inject --session-dir $session --baseline-dir $base --profile auto
& $wf status --session-dir $session
& $wf rollback --session-dir $session --baseline-dir $base
& $wf export-diagnostics --session-dir $session --out-zip '.\诊断 01.zip'
```

菜单 **9** 对应 `workbench --open` 和 `workbench --backup-gui`。`workbench --print-path` 仅显示网页位置。

## 菜单 7 · 驱动和断电说明

| 设备 | 处理边界 |
| --- | --- |
| 普通存储 `054C:0E8A` | 保留系统 `USBSTOR`。切勿用 Zadig 替换。 |
| 服务模式 `054C:0336` | 仅这个 ID 可通过 Zadig 绑定 `WinUSB` 或 `libusbK`。离线预演无需改动。 |
| `054C:096F` | 需要拔电池冷启。确认可以安全断电后，拔 USB、关机、拔电池至少 **60 秒**，装回冷启。 |

`ASPECT6_LIVE_DEVICE_ENABLED = False`，`CAMERA_WRITE_ENABLED = False`。静态写锁永久关闭，交互菜单默认只跑离线演练。GUI 或 CLI 执行实机 v2 `inject`/`rollback` 必须同时满足全部 3 项确认（固件 `2.01`、电量 `>50%`、知悉硬件风险）、`--i-understand-hardware-risks`、`A7C2_UNLOCK_UNIVERSAL_LIVE=1` 与 Gate 1 非零 64 位序列号指纹绑定（v1 实机写入永久阻断）。“联机只读检测”单独请求确认，会访问 USB。预演无需断电。冷启本身不能证明守卫已卸载或原厂 `bootin.elf` 已恢复。

**P0-01 仍未关闭。** 纯原厂 2.01 的实机验证尚未完成。若断电导致设备在 Linux 或守卫运行前无法启动，守卫可能无法回退。离线通过不能保证实体机无损恢复。
