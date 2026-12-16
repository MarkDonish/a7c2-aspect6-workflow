#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUTF8=1
VENV="$REPO_ROOT/.venv"
VENV_PY="$VENV/bin/python"
PMCA="$REPO_ROOT/.vendor/Sony-PMCA-RE"
WITH_PMCA=0
case "${1:-}" in
    --with-pmca) WITH_PMCA=1; shift ;;
    --help|-h) printf '%s\n' '用法  install-deps-macos.sh [--with-pmca]'; exit 0 ;;
esac
if (( $# )); then
    printf '%s\n' '仅支持 --with-pmca，省略此项时不下载 Sony-PMCA-RE。' >&2
    exit 2
fi
if ! command -v python3 >/dev/null; then
    printf '%s\n' '未找到 python3，请先安装 Python 3.11 或更高版本。' >&2
    exit 1
fi
if [[ ! -e "$VENV" && ! -L "$VENV" ]]; then
    python3 -B -c 'import sys; sys.version_info >= (3, 11) or sys.exit("完整构建需要 Python 3.11+。")'
    python3 -B -m venv "$VENV"
fi
if [[ -L "$VENV" || ! -f "$VENV/pyvenv.cfg" || ! -x "$VENV_PY" ]]; then
    printf '%s\n' '已有 .venv 不是本项目可用的虚拟环境，已保留原目录并停止。' >&2
    exit 1
fi
"$VENV_PY" -B -c 'import sys; sys.prefix != sys.base_prefix and sys.version_info >= (3, 11) or sys.exit("需要 Python 3.11+ 虚拟环境。")'
"$VENV_PY" -B -m pip install --disable-pip-version-check --no-compile \
    pyusb libusb-package Pillow unicorn capstone pyelftools ziglang pytest

if [[ ! -d "$PMCA/pmca" ]]; then
    if (( ! WITH_PMCA )); then
        printf '%s\n' '未找到可选组件 .vendor/Sony-PMCA-RE/pmca。需要时可加 --with-pmca。'
    elif [[ -L "$REPO_ROOT/.vendor" || -L "$PMCA" || -e "$PMCA" ]]; then
        printf '%s\n' '目标已存在或为符号链接，已停止以保护原目录。' >&2
        exit 1
    elif command -v git >/dev/null; then
        mkdir -p "$REPO_ROOT/.vendor"
        git clone https://github.com/ma1co/Sony-PMCA-RE.git "$PMCA"
        if [[ ! -d "$PMCA/pmca" ]]; then
            printf '%s\n' '下载的仓库缺少 pmca 目录。' >&2
            exit 1
        fi
    else
        printf '%s\n' '未找到 git。安装 Git 后可在项目根目录手动运行' \
            'git clone https://github.com/ma1co/Sony-PMCA-RE.git .vendor/Sony-PMCA-RE'
    fi
fi
if [[ -d "$PMCA/pmca" && -z "${A7C2_PMCA_PATH:-}" ]]; then
    export A7C2_PMCA_PATH="$PMCA"
fi
if ! command -v brew >/dev/null || ! brew list --versions libusb >/dev/null 2>&1 ||
   ! command -v qemu-system-aarch64 >/dev/null || ! command -v dtc >/dev/null; then
    printf '%s\n' '缺少可选系统工具。需要模拟演练或系统 libusb 时可用 Homebrew 安装' \
        'brew install libusb qemu dtc'
fi
printf '%s\n' 'Python 依赖已安装。现在校验并在需要时自动编译 3 份本地工作库。'
if ! "$VENV_PY" -B "$REPO_ROOT/aspect6/tools/a7c2_gui.py" --verify-workers >/dev/null 2>&1; then
    printf '%s\n' '本地工作库缺失或需更新，正在使用 ziglang 自动本地编译…'
fi
"$VENV_PY" -B "$REPO_ROOT/aspect6/tools/a7c2_workflow.py" prepare-workers
printf '%s\n' '可双击 launchers/macos/a7c2-workflow.command，选择 1 打开桌面窗口。'
