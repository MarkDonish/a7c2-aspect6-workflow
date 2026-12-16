# A7C II · macOS 离线工作流

适用于 Sony ILCE-7CM2（A7C II）固件 2.01。请断开相机。体检和 Gate 1 预检可以直接运行。后面的步骤需要事先保存的本机完整备份，包含 73 个目标文件。

## 1. 准备环境

在终端进入项目根目录（能看到 `aspect6` 和 `launchers` 的那一层）。`--help` 和 `doctor` 只需 Python 3.10+ 标准库。完整构建使用 Python 3.11+，建议 3.12。

```bash
./launchers/macos/install-deps-macos.sh
./launchers/macos/a7c2-workflow.sh doctor
```

安装器使用项目的 `.venv`，不会安装系统驱动。pip 默认使用配置的软件源。在隔离电脑上，先备好适配本机系统、架构和 Python 版本的全部 wheel，再改用以下命令。

```bash
PIP_NO_INDEX=1 PIP_FIND_LINKS="$PWD/wheels" ./launchers/macos/install-deps-macos.sh
```

如需系统 libusb、QEMU 和设备树编译器，可在备有 Homebrew 的环境执行 `brew install libusb qemu dtc`。普通离线预检无需这些工具。图标构建使用 Arial Bold，如系统没有默认字体，可用 `ASPECT6_ICON_FONT` 指向本机的 Arial Bold 字体文件。

## 2. 使用入口

在 Finder 双击 `launchers/macos/a7c2-workflow.command`，按数字选择操作。菜单输入完整路径即可，含空格时也无需另加引号。命令行传参时请给路径加引号。启动器优先选用项目的 `.venv/bin/python`，其次使用 `python3`。

```bash
./launchers/macos/a7c2-workflow.sh --help
./launchers/macos/a7c2-workflow.sh backup --help
./launchers/macos/a7c2-workflow.sh doctor --json
```

菜单 7 可打开本地网页或文件备份助手。命令行可分别使用 `workbench --open` 和 `workbench --backup-gui`。`workbench --print-path` 只显示网页路径。开发包可能缺少 `workbench/`，不影响其他离线命令。

## 3. 从已有备份到两道预检

将 `base` 换成本机备份中的 `original` 目录，`out` 换成备份目录之外的新目录。下列命令通过 `&&` 在任一步失败时停止。

```bash
wf="./launchers/macos/a7c2-workflow.sh"
base="$PWD/backups/stock_201_20261028/original"
out="$PWD/离线构建 01"

"$wf" doctor &&
"$wf" backup --full-73 --dry-run &&
"$wf" preflight --baseline-dir "$base" --json-out "$out/check.json" --md-out "$out/check.md" &&
"$wf" build --baseline-dir "$base" --out-dir "$out" --profile auto &&
"$wf" guard --dry-run --guard-abi v2 --universal-dir "$out" &&
"$wf" apply --dry-run --guard-abi v2 --universal-dir "$out" --baseline-dir "$base"
```

- **Gate 1 不会生成备份。** `backup --full-73` 默认进入 `--dry-run`，只列出检查计划。没有完整备份时请停在这里。
- 在 `check.md` 中查看分类和冲突。遇到 `conflict_blocked`（退出码 2）请停止。自定义备份需要官方 2.01 参考文件，给 `preflight` 与 `build` 都加上 `--official-dir "$PWD/extracted/targets"`，按实际位置替换该目录。
- 完成构建后检查 `universal_build_summary.json` 的 `host_roundtrip`，正向和回退应各匹配 73/73。仅检查往返时可用 `build --skip-shim`，此时没有 v2 守卫文件，不能继续后两步。两道预检都使用完整构建的输出根目录。

## 4. 安全边界

`ASPECT6_LIVE_DEVICE_ENABLED = False`，`CAMERA_WRITE_ENABLED = False`。菜单只执行离线操作。命令行会原样转发显式参数，请勿使用 `--live` 或 `--cleanup-only`。离线流程无需设置 `A7C2_PMCA_PATH` 或 `A7C2_PINNED_SERIAL_SHA256`，不要把机身信息、备份或私有构建结果上传。

macOS 无需 Zadig。换用 Windows 时，普通 MSC `054C:0E8A` 必须保留系统 `USBSTOR`，仅服务模式 `054C:0336` 才涉及 Zadig 的 `WinUSB` / `libusbK`。

**纯原厂 2.01 尚未实体机实测。** P0-01 物理掉电风险仍未关闭。若掉电导致设备在 Linux 和守卫启动前就无法继续启动，守卫可能没有执行回退的机会。离线往返和模拟演练均无法证明这种情况下能恢复。流程在 Gate 3 预检结束。
