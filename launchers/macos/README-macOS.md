# Sony A7C II · macOS 桌面工作流

适用机型为 ILCE-7CM2，固件 2.01。**请保持相机断开。** 本版可在电脑上校验备份、演练注入与回滚、保存断点和导出诊断。预演不会生成机身备份，也不会改变相机。

## 安装与启动

在包含 `aspect6` 和 `launchers` 的项目根目录打开终端。请使用 Python 3.11+，建议 3.12。桌面窗口还需要 Tk 和可用的图形会话。

```bash
./launchers/macos/install-deps-macos.sh
wf="./launchers/macos/a7c2-workflow.sh"
"$wf" doctor
"$wf" gui
```

- 安装器使用项目的 `.venv`。安装完依赖后先检查 3 份 C 工作库、构建清单和 ELF，缺失时自动调用 `prepare-workers` 用本地 `ziglang` 编译。GUI 的「环境与驱动」页也提供「强制重建工作库」按钮。
- 如需可选的 Sony-PMCA-RE（MIT），安装时加 `--with-pmca`。有 Git 时下载到 `.vendor/Sony-PMCA-RE`，未安装 Git 时显示手动命令。已有的 `A7C2_PMCA_PATH` 优先。
- 完全离线安装需备齐本机匹配的 wheel，省略下载选项并运行 `PIP_NO_INDEX=1 PIP_FIND_LINKS="$PWD/wheels" ./launchers/macos/install-deps-macos.sh`。
- 也可在 Finder 双击 `launchers/macos/a7c2-workflow.command`，选 **1**。无窗口时可用 `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B aspect6/tools/a7c2_gui.py --check` 查看 JSON。`tk_available` 表示可找到模块，图形会话需另行确认。

## 桌面操作

1. **环境与驱动**　运行体检、校验工作库和 USB 离线演练。`usb-check` 默认列出 3 轮、每次读取上限 20 秒的计划，不枚举 USB。
2. **一键通用注入（断点续跑）**　选择备份目录之外的独立会话目录。基线选择本机完整备份中的 `original`，优先用 `auto` 自动识别 `stock_201`、`dev_custom_looks_201` 或 `custom_201`。自定义备份可指定官方 2.01 参考目录。离线预演不会创建第二备份。点“注入离线演练 / 续跑”。
3. **查看断点**　缺少基线时流程会停在等待备份。再次选择同一会话和外部基线后续跑。出现 `conflict_blocked` 时先核对预检报告。完整预演应核对正向和回退各 73/73。
4. **一键无损回滚与卸载**　沿用原会话和基线，点“回滚与卸载预演”。此处只验证回滚产物。两页的实机双确认复选框默认全部不勾选，仅在全部勾选且二次弹窗确认后才触发实机命令。
5. **日志与诊断导出**　选择会话，另存为 ZIP，分享前核对内容。清空窗口日志不会删除会话。**电脑端工作台** 可打开离线网页或文件备份助手，需发布包内含 `workbench/`。

## 命令行预演

替换示例路径，每步成功后再继续。续跑时复用 `session`，外部基线需再次传入。可在 `inject` 后追加 `--second-backup-dir` 和 `--official-dir` 及对应路径。

```bash
wf="./launchers/macos/a7c2-workflow.sh"
session="$PWD/会话 01"
base="$PWD/本机备份/original"
"$wf" doctor --json
"$wf" prepare-workers
"$wf" usb-check --rounds 3 --max-read-seconds 20
"$wf" inject --session-dir "$session" --baseline-dir "$base" --profile auto
"$wf" status --session-dir "$session"
"$wf" rollback --session-dir "$session" --baseline-dir "$base"
"$wf" export-diagnostics --session-dir "$session" --out-zip "$PWD/诊断 01.zip"
```

菜单 **8** 对应 `workbench --open` 和 `workbench --backup-gui`。`workbench --print-path` 只显示网页路径。

## 连接与恢复边界

- `ASPECT6_LIVE_DEVICE_ENABLED = False`，`CAMERA_WRITE_ENABLED = False`。静态写锁永久关闭，交互菜单默认只跑离线演练。GUI 或 CLI 执行实机 v2 `inject`/`rollback` 必须同时满足全部 3 项确认（固件 `2.01`、电量 `>50%`、知悉硬件风险）、`--i-understand-hardware-risks`、`A7C2_UNLOCK_UNIVERSAL_LIVE=1` 与 Gate 1 非零 64 位序列号指纹绑定（v1 实机写入永久阻断）。
- “联机只读检测”单独请求确认，会访问 USB。联机前关闭“照片”（Photos）和“图像捕捉”（Image Capture）。只读访问可能需要 `sudo` 权限，请勿以管理员身份启动整个 GUI。
- macOS 无需 Zadig。Windows 的 `054C:0E8A` 保留 `USBSTOR`，仅 `054C:0336` 涉及 Zadig 的 `WinUSB` 或 `libusbK`。`054C:096F` 涉及拔电池冷启。
- 离线演练无需断电。仅在已明确可以安全断电后，拔 USB、关机、拔电池至少 **60 秒**，再装回冷启。冷启后仍需复核守卫卸载情况和原厂 `bootin.elf` 完整性。
- **P0-01 仍未关闭。** 纯原厂 2.01 的实体机验证尚未完成。若在 Linux 或守卫启动前断电，可能无法自动恢复。离线通过不能证明实体机可无损回滚。
