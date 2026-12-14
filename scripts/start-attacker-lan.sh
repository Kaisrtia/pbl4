#!/usr/bin/env bash
# ==============================================================================
# MÁY 2 (ATTACKER - NATIVE LINUX): KHỞI CHẠY ATTACKER CONTROLLER & CONTINUOUS LOOP (F1-T2)
# Cách dùng:
#   sudo TARGET_IP=192.168.1.101 MONITOR_IP=192.168.1.103 ./scripts/start-attacker-lan.sh
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ATTACKER_DIR="${REPO_ROOT}/attacker"

detect_iface() {
  if [[ -n "${NET_IFACE:-}" ]]; then
    echo "$NET_IFACE"
    return
  fi
  ip route show default 2>/dev/null | awk '/default/ {print $5; exit}' || echo "eth0"
}

detect_ip() {
  local iface="$1"
  ip -o -4 addr show dev "$iface" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1
}

NET_IFACE="$(detect_iface)"
export ATTACKER_BIND="${ATTACKER_BIND:-0.0.0.0}"
export HACKER_API_PORT="${HACKER_API_PORT:-19090}"
export EXFIL_RECEIVER_PORT="${EXFIL_RECEIVER_PORT:-9001}"
export SERVER_IP="${TARGET_IP:-${SERVER_IP:?Thieu TARGET_IP (IP May 1 Target Server)}}"
export SERVER_PORT="${TARGET_PORT:-${SERVER_PORT:-18000}}"
export TARGET_SSH_PORT="${TARGET_SSH_PORT:-22}"
export HACKER_IP="${ATTACKER_IP:-${HACKER_IP:-$(detect_ip "$NET_IFACE")}}"
export MONITOR_IP="${MONITOR_IP:-${GODVIEW_IP:?Thieu MONITOR_IP (IP May 3 God-View)}}"
export GODVIEW_PORT="${GODVIEW_PORT:-4000}"
export GODVIEW_TELEMETRY_URL="${GODVIEW_TELEMETRY_URL:-http://${MONITOR_IP}:${GODVIEW_PORT}/api/events/attack}"
export ATTACKER_API_TOKEN="${ATTACKER_API_TOKEN:-pbl4-lan-attacker-token-2026}"
export ALLOW_GODVIEW_RESET="${ALLOW_GODVIEW_RESET:-1}"
export NET_IFACE

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[WARN] Khong chay voi sudo/root: cac kich ban raw packet (S2 SYN Flood, S5 ARP Spoof, S6 TCP RST) can quyen CAP_NET_RAW / root."
fi

echo "============================================================"
echo "  PBL4 MAY 2 (ATTACKER) — NATIVE LINUX LAUNCHER (F1-T2)"
echo "============================================================"
echo "  Attacker Web UI : http://${HACKER_IP}:${HACKER_API_PORT}"
echo "  API Token       : ${ATTACKER_API_TOKEN}"
echo "  NIC LAN         : ${NET_IFACE} (${HACKER_IP})"
echo "  Target (May 1)  : http://${SERVER_IP}:${SERVER_PORT} (SSH :${TARGET_SSH_PORT})"
echo "  Monitor (May 3) : ${GODVIEW_TELEMETRY_URL}"
echo "============================================================"

cd "$ATTACKER_DIR"
if [[ ! -d node_modules ]]; then
  echo "[INFO] Dang cai dependencies cho attacker..."
  npm ci
fi

exec npm run dev
