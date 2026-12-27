#!/usr/bin/env bash
# Apply resource limits only to the built Target and its descendants.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -f target-app/server/dist/main.js || ! -d target-app/server/node_modules ]]; then
  echo "Build target-app/server trước khi chạy với giới hạn tài nguyên." >&2
  exit 1
fi
exec systemd-run --user --scope --quiet -p CPUQuota=100% -p MemoryMax=512M -p TasksMax=128 \
  prlimit --nofile=1024:1024 -- bash scripts/start-target-lan.sh --skip-build --godview-port 4000 "$@"
