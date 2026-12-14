#!/usr/bin/env bash
# ==============================================================================
# MÁY 1 (TARGET SERVER - NATIVE LINUX): KHỞI CHẠY BỘ AGENT MẠNG & HĐH (F1-T2)
# Chạy đồng thời:
#   1. integration/host_agent.py      — Thu thập /proc/net/tcp, /proc/net/arp, lsof, pstree, cgroups
#   2. integration/defense_agent.py   — API :18080 nhận lệnh Dynamic iptables IP Block & L1/L2 Shield
#   3. integration/packet_sniffer.py  — Bắt gói tin thật (Scapy/tcpdump) đẩy về God-View :4000
#
# Cách dùng:
#   sudo MONITOR_IP=192.168.1.103 ATTACKER_IP=192.168.1.102 ./scripts/start-target-agent-lan.sh
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

detect_iface() {
  if [[ -n "${NET_IFACE:-}" ]]; then
    echo "$NET_IFACE"
    return
  fi
  local dev
  dev="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
  if [[ -n "$dev" ]]; then
    echo "$dev"
    return
  fi
  ip -o -4 addr show up scope global 2>/dev/null | awk '{print $2; exit}' || echo "eth0"
}

detect_ip() {
  local iface="$1"
  ip -o -4 addr show dev "$iface" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1
}

NET_IFACE="$(detect_iface)"
TARGET_IP="${TARGET_IP:-$(detect_ip "$NET_IFACE")}"
TARGET_PORT="${TARGET_PORT:-18000}"
TARGET_AGENT_PORT="${TARGET_AGENT_PORT:-18080}"
MONITOR_IP="${MONITOR_IP:?Thieu MONITOR_IP (IP May 3 God-View), vi du: MONITOR_IP=192.168.1.103}"
MONITOR_PORT="${MONITOR_PORT:-4000}"
ATTACKER_IP="${ATTACKER_IP:-192.168.1.102}"
CLIENT_IP="${CLIENT_IP:-$MONITOR_IP}"
DRY_RUN="${DEFENSE_DRY_RUN:-0}"
ENABLE_SNIFFER="${ENABLE_SNIFFER:-1}"

if [[ "$DRY_RUN" != "1" && "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[ERROR] Can chay bang sudo/root (hoac cap CAP_NET_ADMIN + CAP_NET_RAW) de dung iptables & bat goi tin that." >&2
  echo "        Hoac thu chay che do mo phong an toan: DEFENSE_DRY_RUN=1 MONITOR_IP=$MONITOR_IP $0" >&2
  exit 1
fi

GODVIEW_URL="http://${MONITOR_IP}:${MONITOR_PORT}"
PIDS=()

cleanup() {
  echo ""
  echo "[TARGET-LAN] Dang dung cac agent Mang & HDH..."
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup INT TERM EXIT

echo "============================================================"
echo "  PBL4 MAY 1 (TARGET SERVER) — NATIVE LINUX NETWORK/OS AGENTS"
echo "============================================================"
echo "  NIC LAN         : $NET_IFACE ($TARGET_IP)"
echo "  Target App Port : :$TARGET_PORT"
echo "  Defense Agent   : http://${TARGET_IP}:${TARGET_AGENT_PORT}"
echo "  Monitor (May 3) : $GODVIEW_URL (Whitelisted)"
echo "  Attacker (May 2): $ATTACKER_IP"
echo "  Dry-run mode    : $DRY_RUN"
echo "============================================================"

# 1. Host Telemetry Agent (/proc/net/tcp, /proc/net/arp, lsof, pstree)
HOST_AGENT_TARGET_IP="$TARGET_IP" \
HOST_AGENT_CLIENT_IP="$CLIENT_IP" \
HOST_AGENT_ATTACKER_IP="$ATTACKER_IP" \
GODVIEW_HOST_TELEMETRY_URL="${GODVIEW_URL}/api/telemetry/host" \
python3 -u "${REPO_ROOT}/integration/host_agent.py" \
  --node target-server \
  --endpoint "${GODVIEW_URL}/api/telemetry/host" \
  --interval "${HOST_AGENT_INTERVAL:-3}" &
PIDS+=($!)
echo "[OK] host_agent.py started (PID=${PIDS[-1]})"

# 2. Target Defense Control Agent (:18080 — Dynamic iptables IP Block & L1/L2 Shields)
DEFENSE_AGENT_ARGS=(
  --host 0.0.0.0
  --port "$TARGET_AGENT_PORT"
  --iface "$NET_IFACE"
  --target-port "$TARGET_PORT"
  --client-ip "$CLIENT_IP"
  --whitelist "127.0.0.1,${MONITOR_IP},${TARGET_IP}"
)
if [[ "$DRY_RUN" == "1" ]]; then
  DEFENSE_AGENT_ARGS+=(--dry-run)
fi
python3 -u "${REPO_ROOT}/integration/defense_agent.py" "${DEFENSE_AGENT_ARGS[@]}" &
PIDS+=($!)
echo "[OK] defense_agent.py started on :${TARGET_AGENT_PORT} (PID=${PIDS[-1]})"

# 3. Live Packet Sniffer Agent (Scapy / tcpdump -> POST /api/telemetry/packets)
if [[ "$ENABLE_SNIFFER" == "1" ]]; then
  SNIFFER_ARGS=(
    --iface "$NET_IFACE"
    --endpoint "${GODVIEW_URL}/api/telemetry/packets"
    --target-ip "$TARGET_IP"
    --target-port "$TARGET_PORT"
    --attacker-ip "$ATTACKER_IP"
  )
  if [[ "$DRY_RUN" == "1" ]]; then
    SNIFFER_ARGS+=(--dry-run)
  fi
  python3 -u "${REPO_ROOT}/integration/packet_sniffer.py" "${SNIFFER_ARGS[@]}" &
  PIDS+=($!)
  echo "[OK] packet_sniffer.py started on ${NET_IFACE} (PID=${PIDS[-1]})"
fi

echo "[READY] Toan bo Agent May 1 dang chay. Nhan Ctrl+C de dung."
wait -n "${PIDS[@]}"
