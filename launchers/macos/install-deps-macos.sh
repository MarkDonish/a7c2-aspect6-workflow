#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
export PYTHONDONTWRITEBYTECODE=1
VENV="$REPO_ROOT/.venv"
PY="$VENV/bin/python"

if ! command -v python3 >/dev/null; then
    printf '%s\n' '未找到 python3，请先安装 Python 3.11 或更高版本。' >&2
    exit 1
fi
if [[ ! -e "$VENV" && ! -L "$VENV" ]]; then
    python3 -B -c 'import sys; sys.version_info >= (3, 11) or sys.exit("完整构建需要 Python 3.11+。")'
    python3 -B -m venv "$VENV"
fi
if [[ -L "$VENV" || ! -f "$VENV/pyvenv.cfg" || ! -x "$PY" ]]; then
    printf '%s\n' '已有 .venv 不是本项目可用的虚拟环境，已保留原目录并停止。' >&2
    exit 1
fi
"$PY" -B -c 'import sys; sys.prefix != sys.base_prefix and sys.version_info >= (3, 11) or sys.exit("需要 Python 3.11+ 虚拟环境。")'
"$PY" -B -m pip install --disable-pip-version-check --no-compile \
    pyusb libusb-package Pillow unicorn capstone pyelftools ziglang pytest

if ! command -v brew >/dev/null || ! brew list --versions libusb >/dev/null 2>&1 ||
   ! command -v qemu-system-aarch64 >/dev/null || ! command -v dtc >/dev/null; then
    printf '%s\n' '缺少可选系统工具。如需模拟演练或系统 libusb，请在安装 Homebrew 后执行' \
        'brew install libusb qemu dtc'
fi
printf '%s\n' 'Python 依赖已安装。下一步运行 launchers/macos/a7c2-workflow.sh doctor。' \
    '离线构建无需连接相机，也无需设置以下变量。' \
    'A7C2_PMCA_PATH 指向含 pmca 子目录的 Sony-PMCA-RE 根目录。' \
    'A7C2_PINNED_SERIAL_SHA256 仅在本机环境中设置为经核验的机身序列号 SHA-256，勿写入项目。'
