param([Parameter(ValueFromRemainingArguments=$true)][string[]]$CliArgs)

$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:PYTHONUTF8 = "1"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Workflow = Join-Path $RepoRoot 'aspect6\tools\a7c2_workflow.py'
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

function Read-WorkflowPath([string]$Prompt) {
    # 同时接受资源管理器“复制文件地址”带来的双引号。
    return ([string](Read-Host $Prompt)).Trim().Trim([char]34)
}

:menu while ($true) {
    Write-Host ''
    Write-Host 'Sony A7C II · FW 2.01 · Aspect6 离线工作流'
    Write-Host '  1) 环境体检（离线，不碰 USB）'
    Write-Host '  2) Gate 1 只读备份预检（--dry-run，不生成备份）'
    Write-Host '  3) 本机 73 文件冲突预检'
    Write-Host '  4) 一键通用离线构建'
    Write-Host '  5) Gate 2 v2 防变砖守卫预检（--dry-run）'
    Write-Host '  6) Gate 3 v2 写入器预检（--dry-run）'
    Write-Host '  7) 启动电脑端离线工作台 / 文件备份助手'
    Write-Host '  8) Windows USB 驱动说明'
    Write-Host '  0) 退出'
    $Choice = Read-Host '请选择 [0-8]'
    if ([string]::IsNullOrEmpty($Choice)) { exit 0 }
    switch ($Choice) {
        '0' { exit 0 }
        '1' { $CommandArgs = @('doctor') }
        '2' { $CommandArgs = @('backup', '--dry-run', '--full-73') }
        '3' {
            $Baseline = Read-WorkflowPath '备份目录（original）'
            if (-not $Baseline) { continue menu }
            $Official = Read-WorkflowPath '官方 2.01 参考目录（可回车跳过）'
            $CommandArgs = @('preflight', '--baseline-dir', $Baseline)
            if ($Official) { $CommandArgs += @('--official-dir', $Official) }
        }
        '4' {
            $Baseline = Read-WorkflowPath '备份目录（original）'
            if (-not $Baseline) { continue menu }
            $OutputDir = Read-WorkflowPath '新建的输出目录'
            if (-not $OutputDir) { continue menu }
            $CommandArgs = @('build', '--baseline-dir', $Baseline, '--out-dir', $OutputDir, '--profile', 'auto')
        }
        '5' {
            $OutputDir = Read-WorkflowPath '构建输出目录'
            if (-not $OutputDir) { continue menu }
            $CommandArgs = @('guard', '--dry-run', '--guard-abi', 'v2', '--universal-dir', $OutputDir)
        }
        '6' {
            $OutputDir = Read-WorkflowPath '构建输出目录'
            if (-not $OutputDir) { continue menu }
            $Baseline = Read-WorkflowPath '同一份备份目录（original）'
            if (-not $Baseline) { continue menu }
            $CommandArgs = @('apply', '--dry-run', '--guard-abi', 'v2', '--universal-dir', $OutputDir,
                             '--baseline-dir', $Baseline)
        }
        '7' {
            $Action = Read-Host '1) 打开工作台  2) 文件备份助手  0) 返回'
            if ($Action -eq '1') { $CommandArgs = @('workbench', '--open') }
            elseif ($Action -eq '2') { $CommandArgs = @('workbench', '--backup-gui') }
            else { continue menu }
        }
        '8' {
            Write-Host '离线检查无需相机或驱动改动。普通 MSC 054C:0E8A 保留系统 USBSTOR。'
            Write-Host '仅服务模式 054C:0336 可通过 Zadig 绑定 WinUSB 或 libusbK。'
            continue menu
        }
        default {
            Write-Host '请输入 0 到 8。'
            continue menu
        }
    }
    & $Python @PythonArgs -B $Workflow @CommandArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "本次命令退出码为 $LASTEXITCODE，请检查上面的提示。"
    }
}
