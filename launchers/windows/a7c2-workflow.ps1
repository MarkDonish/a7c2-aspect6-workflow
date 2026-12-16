# Keep Python options intact, including flags that also have PowerShell meanings.
$CliArgs = $args
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONUTF8 = '1'
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Workflow = Join-Path $RepoRoot 'aspect6\tools\a7c2_workflow.py'
$Pmca = Join-Path $RepoRoot '.vendor\Sony-PMCA-RE'
if (-not $env:A7C2_PMCA_PATH -and (Test-Path -LiteralPath (Join-Path $Pmca 'pmca') -PathType Container)) {
    $env:A7C2_PMCA_PATH = $Pmca
}
$Python = Join-Path $RepoRoot '.venv\Scripts\python.exe'
$PythonArgs = @()
if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    if (Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue) {
        $Python = 'py.exe'
        $PythonArgs = @('-3')
    } elseif (Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue) {
        $Python = 'python.exe'
    } else {
        throw '未找到 Python。请安装 Python 3.11+ 并运行 install-deps-windows.ps1。'
    }
}

if ($CliArgs.Count) {
    & $Python @PythonArgs -B $Workflow @CliArgs
    exit $LASTEXITCODE
}
$env:A7C2_UNLOCK_UNIVERSAL_LIVE = $null

function Read-WorkflowPath([string]$Prompt) {
    while ($true) {
        $PathText = ([string](Read-Host $Prompt)).Trim().Trim([char]34)
        if (-not $PathText.StartsWith('-')) { return $PathText }
        Write-Warning '路径不能以 - 开头，请使用完整路径。'
    }
}

:menu while ($true) {
    Write-Host ''
    Write-Host 'Sony A7C II · FW 2.01 · Aspect6'
    Write-Host '  菜单默认离线演练（Dry-Run） · CAMERA_WRITE_ENABLED = False'
    Write-Host '  1) 图形界面 gui'
    Write-Host '  2) 环境体检 doctor'
    Write-Host '  3) 校验或本地编译 3 份 C 工作库 prepare-workers'
    Write-Host '  4) 只读 USB 稳定性检测 usb-check（离线演练）'
    Write-Host '  5) 一键通用注入向导 inject（离线演练 / 断点续跑）'
    Write-Host '  6) 一键无损回滚与卸载 rollback（离线预演）'
    Write-Host '  7) Windows 驱动（054C:0E8A/054C:0336）与 054C:096F 断电说明'
    Write-Host '  8) 导出脱敏诊断包 export-diagnostics'
    Write-Host '  9) 电脑端工作台 workbench'
    Write-Host '  0) 退出'
    $Choice = Read-Host '请选择 [0-9]'
    if ([string]::IsNullOrEmpty($Choice)) { exit 0 }
    switch ($Choice) {
        '0' { exit 0 }
        '1' { $CommandArgs = @('gui') }
        '2' { $CommandArgs = @('doctor') }
        '3' { $CommandArgs = @('prepare-workers') }
        '4' { $CommandArgs = @('usb-check') }
        { $_ -in '5', '6' } {
            $SessionDir = Read-WorkflowPath '会话目录（续跑时使用原目录）'
            if (-not $SessionDir) { continue menu }
            $Action = Read-Host '1) 离线预演 / 续跑  2) 查看会话状态  0) 返回'
            if ($Action -eq '2') {
                $CommandArgs = @('status', '--session-dir', $SessionDir)
            } elseif ($Action -eq '1') {
                if ($Choice -eq '5') {
                    $CommandArgs = @('inject', '--session-dir', $SessionDir, '--profile', 'auto')
                } else {
                    $CommandArgs = @('rollback', '--session-dir', $SessionDir)
                }
                $Baseline = Read-WorkflowPath '基线目录（可回车跳过）'
                if ($Baseline) { $CommandArgs += @('--baseline-dir', $Baseline) }
                if ($Choice -eq '5') {
                    $Second = Read-WorkflowPath '第二备份目录（可回车跳过）'
                    $Official = Read-WorkflowPath '官方参考目录（可回车跳过）'
                    if ($Second) { $CommandArgs += @('--second-backup-dir', $Second) }
                    if ($Official) { $CommandArgs += @('--official-dir', $Official) }
                }
            } else { continue menu }
        }
        '7' {
            Write-Host '普通 MSC 054C:0E8A 请保留系统 USBSTOR。'
            Write-Host '仅服务模式 054C:0336 可通过 Zadig 绑定 WinUSB 或 libusbK。'
            Write-Host '054C:096F 需要冷启。确认可以断电后，拔 USB → 关机 → 拔电池至少 60 秒 → 装回冷启。'
            continue menu
        }
        '8' {
            $SessionDir = Read-WorkflowPath '会话目录'
            if (-not $SessionDir) { continue menu }
            $OutputZip = Read-WorkflowPath '保存诊断包到（.zip）'
            if (-not $OutputZip) { continue menu }
            $CommandArgs = @('export-diagnostics', '--session-dir', $SessionDir, '--out-zip', $OutputZip)
        }
        '9' {
            $Action = Read-Host '1) 打开工作台  2) 文件备份助手  0) 返回'
            if ($Action -eq '1') { $CommandArgs = @('workbench', '--open') }
            elseif ($Action -eq '2') { $CommandArgs = @('workbench', '--backup-gui') }
            else { continue menu }
        }
        default {
            Write-Host '请输入 0 到 9。'
            continue menu
        }
    }
    & $Python @PythonArgs -B $Workflow @CommandArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "本次命令退出码为 $LASTEXITCODE，请检查上面的提示。"
    }
}
