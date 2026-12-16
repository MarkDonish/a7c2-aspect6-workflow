#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
export PYTHONDONTWRITEBYTECODE=1
PY="$REPO_ROOT/.venv/bin/python"
if [[ ! -x "$PY" ]]; then
    PY=python3
fi
if (( $# )); then
    exec "$PY" -B "$REPO_ROOT/aspect6/tools/a7c2_workflow.py" "$@"
fi

while true; do
    printf '%s\n' '' 'Sony A7C II · FW 2.01 · Aspect6 离线工作流' \
        '  1) 环境体检（离线，不碰 USB）' \
        '  2) Gate 1 只读备份预检（--dry-run，不生成备份）' \
        '  3) 本机 73 文件冲突预检' \
        '  4) 一键通用离线构建' \
        '  5) Gate 2 v2 防变砖守卫预检（--dry-run）' \
        '  6) Gate 3 v2 写入器预检（--dry-run）' \
        '  7) 启动电脑端离线工作台 / 文件备份助手' \
        '  0) 退出'
    IFS= read -r -p '请选择 [0-7] ' choice || exit 0
    case "$choice" in
        0) exit 0 ;;
        1) args=(doctor) ;;
        2) args=(backup --dry-run --full-73) ;;
        3|4)
            IFS= read -r -p '备份目录（original） ' baseline || exit 0
            [[ -n "$baseline" ]] || continue
            if [[ "$choice" == 3 ]]; then
                IFS= read -r -p '官方 2.01 参考目录（可回车跳过） ' official || exit 0
                args=(preflight --baseline-dir "$baseline")
                if [[ -n "$official" ]]; then
                    args+=(--official-dir "$official")
                fi
            else
                IFS= read -r -p '新建的输出目录 ' output || exit 0
                [[ -n "$output" ]] || continue
                args=(build --baseline-dir "$baseline" --out-dir "$output" --profile auto)
            fi
            ;;
        5|6)
            IFS= read -r -p '构建输出目录 ' output || exit 0
            [[ -n "$output" ]] || continue
            if [[ "$choice" == 5 ]]; then
                args=(guard --dry-run --guard-abi v2 --universal-dir "$output")
            else
                IFS= read -r -p '同一份备份目录（original） ' baseline || exit 0
                [[ -n "$baseline" ]] || continue
                args=(apply --dry-run --guard-abi v2 --universal-dir "$output" --baseline-dir "$baseline")
            fi
            ;;
        7)
            IFS= read -r -p '1) 打开工作台  2) 文件备份助手  0) 返回 ' action || exit 0
            case "$action" in
                1) args=(workbench --open) ;;
                2) args=(workbench --backup-gui) ;;
                *) continue ;;
            esac
            ;;
        *) printf '%s\n' '请输入 0 到 7。' ; continue ;;
    esac
    "$PY" -B "$REPO_ROOT/aspect6/tools/a7c2_workflow.py" "${args[@]}" ||
        printf '本次命令退出码为 %s，请检查上面的提示。\n' "$?" >&2
done
