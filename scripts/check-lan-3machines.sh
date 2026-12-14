#!/usr/bin/env bash
# ==============================================================================
# KIỂM TRA THÔNG MẠNG LAN 3 MÁY THẬT TRƯỚC KHI DEMO (F1-T2)
# Cách dùng:
#   ./scripts/check-lan-3machines.sh <TARGET_IP> <ATTACKER_IP> <MONITOR_IP>
# ==============================================================================
set -euo pipefail

TARGET_IP="${1:-${TARGET_IP:-192.168.1.101}}"
ATTACKER_IP="${2:-${ATTACKER_IP:-192.168.1.102}}"
MONITOR_IP="${3:-${MONITOR_IP:-192.168.1.103}}"

TARGET_PORT="${TARGET_PORT:-18000}"
TARGET_AGENT_PORT="${TARGET_AGENT_PORT:-18080}"
ATTACKER_PORT="${ATTACKER_PORT:-19090}"
MONITOR_PORT="${MONITOR_PORT:-4000}"

PASS=0
FAIL=0

check_ping() {
  local label="$1"
  local ip="$2"
  if ping -c 1 -W 2 "$ip" >/dev/null 2>&1; then
    echo "  [PASS] PING $label ($ip)"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] PING $label ($ip) — kiem tra cung mang Wi-Fi/LAN & Firewall ICMP"
    FAIL=$((FAIL + 1))
  fi
}

check_http() {
  local label="$1"
  local url="$2"
  if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
    echo "  [PASS] HTTP $label -> $url"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] HTTP $label -> $url"
    FAIL=$((FAIL + 1))
  fi
}

echo "============================================================"
echo "  PBL4 3-MACHINE REAL LAN CONNECTIVITY PREFLIGHT (F1-T2)"
echo "============================================================"
echo "  May 1 (Target)  : $TARGET_IP (App :$TARGET_PORT | Agent :$TARGET_AGENT_PORT)"
echo "  May 2 (Attacker): $ATTACKER_IP (Web UI :$ATTACKER_PORT)"
echo "  May 3 (Monitor) : $MONITOR_IP (God-View :$MONITOR_PORT)"
echo "------------------------------------------------------------"

check_ping "May 1 Target" "$TARGET_IP"
check_ping "May 2 Attacker" "$ATTACKER_IP"
check_ping "May 3 Monitor" "$MONITOR_IP"

check_http "Target ElectroShop Health" "http://${TARGET_IP}:${TARGET_PORT}/api/system/health"
check_http "Target Defense Agent" "http://${TARGET_IP}:${TARGET_AGENT_PORT}/health"
check_http "Attacker Controller" "http://${ATTACKER_IP}:${ATTACKER_PORT}/health"
check_http "God-View Monitor Health" "http://${MONITOR_IP}:${MONITOR_PORT}/api/health"
check_http "God-View LAN Status" "http://${MONITOR_IP}:${MONITOR_PORT}/api/lan/status"

echo "------------------------------------------------------------"
echo "  TONG KET: PASS=$PASS | FAIL=$FAIL"
echo "============================================================"
if [[ "$FAIL" -gt 0 ]]; then
  exit 1
fi
