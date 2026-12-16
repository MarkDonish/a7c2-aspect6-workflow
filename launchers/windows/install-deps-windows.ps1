param([switch]$UpgradePip, [switch]$WithPmca)

$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:PYTHONUTF8 = "1"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Venv = Join-Path $RepoRoot '.venv'
$Python = Join-Path $Venv 'Scripts\python.exe'
if (-not (Test-Path -LiteralPath $Venv)) {
    if (Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue) {
        $Launcher = 'py.exe'
        $LauncherArgs = @('-3')
    } elseif (Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue) {
        $Launcher = 'python.exe'
        $LauncherArgs = @()
    } else {
        throw '未找到 py -3 或 python。请先安装 Python 3.11+。'
    }
    & $Launcher @LauncherArgs -B -c 'import sys; sys.exit(sys.version_info < (3, 11))'
    if ($LASTEXITCODE -ne 0) { throw '完整构建需要 Python 3.11 或更高版本。' }
    & $Launcher @LauncherArgs -B -m venv $Venv
    if ($LASTEXITCODE -ne 0) { throw '创建项目虚拟环境失败。' }
}
if (((Get-Item -LiteralPath $Venv -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    -not (Test-Path -LiteralPath (Join-Path $Venv 'pyvenv.cfg') -PathType Leaf) -or
    -not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    throw '已有 .venv 不是本项目可用的虚拟环境，已保留原目录并停止。'
}
& $Python -B -c 'import sys; sys.exit(sys.prefix == sys.base_prefix or sys.version_info < (3, 11))'
if ($LASTEXITCODE -ne 0) { throw '需要 Python 3.11+ 虚拟环境。' }
if ($UpgradePip) {
    & $Python -B -m pip install --disable-pip-version-check --no-compile --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw '升级虚拟环境中的 pip 失败。' }
}
& $Python -B -m pip install --disable-pip-version-check --no-compile pyusb libusb-package Pillow unicorn capstone pyelftools ziglang pytest
if ($LASTEXITCODE -ne 0) { throw '依赖安装失败。离线安装时请检查本地 wheel 目录。' }

# 只核对文件，不导入 USB 包，不加载 DLL。
& $Python -B -c "import importlib.util, sys; from pathlib import Path; s=importlib.util.find_spec('libusb_package'); sys.exit(0 if s and any((Path(d)/'libusb-1.0.dll').is_file() for d in s.submodule_search_locations or ()) else 1)"
if ($LASTEXITCODE -ne 0) {
    throw 'libusb-package 内未找到 libusb-1.0.dll。请检查该包是否与当前 Windows 和 Python 架构匹配。'
}

$Vendor = Join-Path $RepoRoot '.vendor'
$Pmca = Join-Path $RepoRoot '.vendor\Sony-PMCA-RE'
$Package = Join-Path $Pmca 'pmca'
if (-not (Test-Path -LiteralPath $Package -PathType Container)) {
    if (-not $WithPmca) {
        Write-Host '未找到可选组件 .vendor\Sony-PMCA-RE\pmca。需要时可加 -WithPmca。'
    } elseif ((Test-Path -LiteralPath $Pmca) -or
              ((Test-Path -LiteralPath $Vendor) -and
               ((Get-Item -LiteralPath $Vendor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint))) {
        throw '目标已存在或为重解析点，已停止以保护原目录。'
    } elseif (Get-Command git.exe -CommandType Application -ErrorAction SilentlyContinue) {
        [void][IO.Directory]::CreateDirectory($Vendor)
        & git.exe clone https://github.com/ma1co/Sony-PMCA-RE.git $Pmca
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $Package -PathType Container)) {
            throw '下载 Sony-PMCA-RE 失败或缺少 pmca 目录。'
        }
    } else {
        Write-Warning '未找到 git。安装 Git 后可在项目根目录手动运行'
        Write-Host 'git clone https://github.com/ma1co/Sony-PMCA-RE.git .vendor\Sony-PMCA-RE'
    }
}
if (-not $env:A7C2_PMCA_PATH -and (Test-Path -LiteralPath $Package -PathType Container)) {
    $env:A7C2_PMCA_PATH = $Pmca
}

Write-Host '依赖和 libusb-1.0.dll 已就绪。现在校验并在需要时自动编译 3 份本地工作库。'
$Workflow = Join-Path $RepoRoot 'aspect6\tools\a7c2_workflow.py'
& $Python -B (Join-Path $RepoRoot 'aspect6\tools\a7c2_gui.py') --verify-workers > $null 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host '本地工作库缺失或需更新，正在使用 ziglang 自动本地编译…'
}
& $Python -B $Workflow prepare-workers
if ($LASTEXITCODE -ne 0) { throw '工作库校验或本地编译失败，请检查上面的提示。' }
Write-Host '可双击 a7c2-workflow.bat，选择 1 打开桌面窗口。离线体检无需连接相机或安装驱动。'
Write-Host '普通 MSC 054C:0E8A 保留系统 USBSTOR。'
Write-Host '仅服务模式 054C:0336 可通过 Zadig 绑定 WinUSB 或 libusbK。'
Write-Host '054C:096F 需要冷启。确认可以断电后，拔 USB → 关机 → 拔电池至少 60 秒 → 装回冷启。'
