# A7C II · Windows 10/11 离线工作流

适用于 Sony ILCE-7CM2（A7C II）固件 2.01。全程保持相机断开。体检和 Gate 1 预检不需要备份，后续步骤需要本机已有的完整备份。

## 1. 一键安装依赖

在项目根目录打开 Windows PowerShell 5.1 或 PowerShell 7+。帮助和体检只需 Python 3.10+ 标准库。请为完整构建安装 Python 3.11+，建议 3.12。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\launchers\windows\install-deps-windows.ps1"
```

安装器优先使用 `py -3`，其次使用 `python`，在项目 `.venv` 内安装依赖。按需在命令末尾加 `-UpgradePip`。脚本检查 `libusb-package` 自带的 `libusb-1.0.dll`，无需另找 DLL。若检查失败，请核对 Python 和 wheel 的系统架构。脚本不会更改系统驱动或持久执行策略。

pip 默认使用已配置的软件源。隔离电脑请先将适配 Windows 和当前 Python 的全部 wheel 放到项目下的 `wheels`，在本次 PowerShell 中设好以下两项，再运行安装命令。

```powershell
$env:PIP_NO_INDEX = '1'
$env:PIP_FIND_LINKS = Join-Path $PWD 'wheels'
```

## 2. 双击或使用命令行

双击 `launchers\windows\a7c2-workflow.bat` 进入中文菜单。菜单 7 打开离线工作台或文件备份助手，菜单 8 显示驱动说明。开发包若缺少 `workbench\`，其余命令仍可用。

```powershell
& '.\launchers\windows\a7c2-workflow.bat' doctor --json
& '.\launchers\windows\a7c2-workflow.ps1' build --help
```

若本机策略不允许直接执行 `.ps1`，可使用上面的 `.bat` 入口。启动器按 `.venv\Scripts\python.exe`、`py -3`、`python` 的顺序选择解释器。它会优先采用 `ASPECT6_ICON_FONT`，否则查找 Windows 自带的 `Fonts\arialbd.ttf`。缺少 Arial Bold 时请把该变量指向本机有效的字体文件。

## 3. USB 驱动说明

离线体检、构建和单测都不需要安装驱动或连接 USB。以下信息仅用于识别两种模式。

| 设备 | 驱动边界 |
| --- | --- |
| 普通 MSC `054C:0E8A` | 保留原厂系统 `USBSTOR`，切勿用 Zadig 替换。 |
| 服务模式 `054C:0336` | 仅这个 ID 涉及通过 Zadig 绑定 `WinUSB` 或 `libusbK`。 |

`A7C2_PMCA_PATH` 指向含 `pmca` 子目录的 Sony-PMCA-RE 根目录。`A7C2_PINNED_SERIAL_SHA256` 仅供本机校验机身身份。离线流程无需设置这两项，切勿把序列号或摘要写进脚本。

## 4. 离线构建和单测

在 PowerShell 中把 `$base` 改为本机备份的 `original` 目录，把 `$out` 改为备份目录之外的新目录。路径可以包含中文和空格。以下命令按顺序执行，任一步失败即停止。

```powershell
$wf = '.\launchers\windows\a7c2-workflow.bat'
$base = '.\backups\stock_201_20261028\original'
$out = '.\离线构建 01'
& $wf doctor
if ($LASTEXITCODE) { throw '体检失败' }
& $wf backup --full-73 --dry-run
if ($LASTEXITCODE) { throw 'Gate 1 预检失败' }
& $wf preflight --baseline-dir $base --json-out "$out\check.json" --md-out "$out\check.md"
if ($LASTEXITCODE) { throw '预检失败，请检查 check.md 和终端提示' }
& $wf build --baseline-dir $base --out-dir $out --profile auto
if ($LASTEXITCODE) { throw '构建失败' }
& $wf guard --dry-run --guard-abi v2 --universal-dir $out
if ($LASTEXITCODE) { throw 'Gate 2 预检失败' }
& $wf apply --dry-run --guard-abi v2 --universal-dir $out --baseline-dir $base
if ($LASTEXITCODE) { throw 'Gate 3 预检失败' }
```

- **Gate 1 不会生成备份。** `backup --full-73` 默认执行 `--dry-run`，没有已有的 73 文件备份时应在此停止。
- 出现 `conflict_blocked` 时退出码为 2。先检查报告。自定义备份需向 `preflight` 和 `build` 都提供 `--official-dir '.\extracted\targets'`，用实际的官方 2.01 参考目录替换示例路径。
- 查看 `universal_build_summary.json` 的 `host_roundtrip`，正向和回退应各匹配 73/73。只做往返验证可加 `--skip-shim`，这样不会生成 v2 守卫文件，请跳过 Gate 2、3。

Windows 原生支持离线预检、构建和对应单测。包含原厂测试备份时，可以直接从项目根目录运行工作流测试。

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
& '.\.venv\Scripts\python.exe' -B -m pytest -q -p no:cacheprovider aspect6/tools/test_a7c2_workflow.py
```

Sony `4.9.337-scel+` 内核的 QEMU 演练另需 WSL2，或安装 Windows 版 `qemu-system-aarch64` 并准备相应演练依赖。本页命令不启动 QEMU。

## 5. 安全红线

`ASPECT6_LIVE_DEVICE_ENABLED = False`，`CAMERA_WRITE_ENABLED = False`。菜单仅提供离线操作。命令行会原样转发显式参数，请勿使用 `--live` 或 `--cleanup-only`。不要上传本机备份、身份信息和构建结果。

**纯原厂 2.01 尚未实体机实测。** P0-01 物理掉电风险仍未关闭。掉电若使设备在 Linux 和守卫启动前就无法继续启动，守卫可能没有执行回退的机会。离线测试通过不能证明实体机在这一边界下可恢复，流程在 Gate 3 预检结束。
