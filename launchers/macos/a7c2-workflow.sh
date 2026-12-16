#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUTF8=1
PY="$REPO_ROOT/.venv/bin/python"
if [[ ! -x "$PY" ]]; then
    PY=python3
fi
if [[ -z "${A7C2_PMCA_PATH:-}" && -d "$REPO_ROOT/.vendor/Sony-PMCA-RE/pmca" ]]; then
    export A7C2_PMCA_PATH="$REPO_ROOT/.vendor/Sony-PMCA-RE"
fi
if (( $# )); then
    exec "$PY" -B "$REPO_ROOT/aspect6/tools/a7c2_workflow.py" "$@"
fi

unset A7C2_UNLOCK_UNIVERSAL_LIVE
WORKFLOW="$REPO_ROOT/aspect6/tools/a7c2_workflow.py"

read_workflow_path() {
    IFS= read -r -p "$1 " path || exit 0
    if [[ "$path" == -* ]]; then
        printf '%s\n' '路径不能以 - 开头，请使用完整路径。' >&2
        return 1
    fi
}

session_args() {
    local path action
    read_workflow_path '会话目录（续跑时使用原目录）' || return 1
    [[ -n "$path" ]] || return 1
    args=("$1" --session-dir "$path")
    if [[ "$1" == export-diagnostics ]]; then
        read_workflow_path '保存诊断包到（.zip）' || return 1
        [[ -n "$path" ]] || return 1
        args+=(--out-zip "$path")
        return 0
    fi
    IFS= read -r -p '1) 离线预演 / 续跑  2) 查看会话状态  0) 返回 ' action || exit 0
    case "$action" in
        1) ;;
        2) args[0]=status; return 0 ;;
        *) return 1 ;;
    esac
    read_workflow_path '基线目录（可回车跳过）' || return 1
    if [[ -n "$path" ]]; then args+=(--baseline-dir "$path"); fi
    if [[ "$1" == inject ]]; then
        read_workflow_path '第二备份目录（可回车跳过）' || return 1
        if [[ -n "$path" ]]; then args+=(--second-backup-dir "$path"); fi
        read_workflow_path '官方参考目录（可回车跳过）' || return 1
        if [[ -n "$path" ]]; then args+=(--official-dir "$path"); fi
        args+=(--profile auto)
    fi
}

while true; do
    printf '%s\n' '' 'Sony A7C II · FW 2.01 · Aspect6' \
        '  菜单默认离线演练（Dry-Run） · CAMERA_WRITE_ENABLED = False' \
        '  联机只读检测前请关闭“照片” Photos 和“图像捕捉” Image Capture。USB 访问可能需要 sudo。' \
        '  1) 打开图形界面（桌面窗口 gui）' \
        '  2) 环境体检（离线 doctor）' \
        '  3) 校验或本地编译 3 份 C 工作库（prepare-workers）' \
        '  4) 只读 USB 稳定性检测（默认离线演练 usb-check）' \
        '  5) 一键通用注入离线演练 / 断点续跑向导（inject）' \
        '  6) 一键无损回滚与卸载预演（rollback）' \
        '  7) 导出脱敏诊断包（export-diagnostics）' \
        '  8) 启动电脑端工作台（workbench）' \
        '  0) 退出'
    IFS= read -r -p '请选择 [0-8] ' choice || exit 0
    case "$choice" in
        0) exit 0 ;;
        1) args=(gui) ;;
        2) args=(doctor) ;;
        3) args=(prepare-workers) ;;
        4) args=(usb-check) ;;
        5) session_args inject || continue ;;
        6) session_args rollback || continue ;;
        7) session_args export-diagnostics || continue ;;
        8)
            IFS= read -r -p '1) 打开工作台  2) 文件备份助手  0) 返回 ' action || exit 0
            case "$action" in
                1) args=(workbench --open) ;;
                2) args=(workbench --backup-gui) ;;
                *) continue ;;
            esac
            ;;
        *) printf '%s\n' '请输入 0 到 8。'; continue ;;
    esac
    "$PY" -B "$WORKFLOW" "${args[@]}" ||
        printf '本次命令退出码为 %s，请检查上面的提示。\n' "$?" >&2
done
