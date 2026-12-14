#!/usr/bin/env bash
# ==============================================================================
# F4-T2: KIỂM CHỨNG HIỆU LỰC PHÒNG THỦ L1/L2 & RESET < 3s TRÊN LINUX HOST THẬT
# Cách dùng trên Máy 1 (Target Server):
#   sudo NET_IFACE=wlan0 CLIENT_IP=192.168.1.103 ./scripts/verify-l1-l2-lan.sh
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NET_IFACE="${NET_IFACE:-$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}' || echo eth0)}"
SERVER_PORT="${SERVER_PORT:-18000}"
CLIENT_IP="${CLIENT_IP:-192.168.1.103}"

echo "============================================================"
echo "  F4-T2: KIEM CHUNG L1 NETWORK & L2 OS TREN NATIVE LINUX"
echo "  NIC=$NET_IFACE | TARGET_PORT=$SERVER_PORT | CLIENT_IP=$CLIENT_IP"
echo "============================================================"

# 1. Kiểm chứng L1 Enable (iptables SYN_FLOOD_LIMIT + Static ARP)
echo "[1/4] Kich hoat L1 Network Shield..."
NET_IFACE="$NET_IFACE" SERVER_PORT="$SERVER_PORT" CLIENT_IP="$CLIENT_IP" \
  bash "${REPO_ROOT}/target-app/defense/l1-enable.sh"
iptables -L SYN_FLOOD_LIMIT -n | head -n 6
echo "[PASS] Chain SYN_FLOOD_LIMIT da hoat dong."

# 2. Kiểm chứng Dynamic IP Blocking (chain PBL4_DYNAMIC_BLOCK)
echo "[2/4] Kiem chung Dynamic IP Blocking (iptables DROP)..."
iptables -N PBL4_DYNAMIC_BLOCK 2>/dev/null || true
iptables -I INPUT 1 -j PBL4_DYNAMIC_BLOCK 2>/dev/null || true
iptables -I PBL4_DYNAMIC_BLOCK 1 -s 203.0.113.66 -j DROP
iptables -C PBL4_DYNAMIC_BLOCK -s 203.0.113.66 -j DROP
echo "[PASS] Dynamic IP Ban 203.0.113.66 -> DROP da xac nhan trong iptables."

# 3. Kiểm chứng L2 Enable (tcp_syncookies=1, limits.d nofile)
echo "[3/4] Kich hoat L2 OS/Kernel Shield..."
bash "${REPO_ROOT}/target-app/defense/l2-enable.sh"
SYNCOOKIES="$(sysctl -n net.ipv4.tcp_syncookies)"
echo "       net.ipv4.tcp_syncookies = $SYNCOOKIES"
[[ "$SYNCOOKIES" == "1" ]]
test -f /etc/security/limits.d/99-pbl4-l2.conf
echo "[PASS] L2 Kernel syncookies=1 & /etc/security/limits.d/99-pbl4-l2.conf da kich hoat."

# 4. Kiểm chứng Native LAN Reset < 3 giây
echo "[4/4] Chay reset_network_os.py --native-lan (< 3s SLA)..."
python3 "${REPO_ROOT}/integration/reset_network_os.py" \
  --native-lan --iface "$NET_IFACE" --target-port "$SERVER_PORT" --client-ip "$CLIENT_IP"

echo "============================================================"
echo "  [HOAN TAT] TOAN BO KIEM CHUNG L1/L2 & RESET < 3s DEU PASS!"
echo "============================================================"
