#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec "$HERE/a7c2-workflow.sh" "$@"
