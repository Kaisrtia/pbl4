#!/usr/bin/env bash
# ==============================================================================
# PBL4 - Native LAN Launcher for Machine 1 (Target Server: ElectroShop + SQLite)
# Task F1-T3 | Phụ trách: Hoàng Trung (TV3)
# ==============================================================================
# Khởi chạy trực tiếp Target Server (không gộp Docker 1 máy) lắng nghe trên
# địa chỉ mạng LAN thật (0.0.0.0:18000) và đẩy Telemetry L7 về Máy 3 (God-View).
#
# Ví dụ sử dụng:
#   ./scripts/start-target-lan.sh --godview-ip 192.168.1.30
#   ./scripts/start-target-lan.sh --godview-ip 192.168.1.30 --port 18000 --dev
# ==============================================================================

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_DIR="${ROOT_DIR}/target-app/server"
CLIENT_DIR="${ROOT_DIR}/target-app/client"

HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-18000}"
GODVIEW_IP="${GODVIEW_IP:-127.0.0.1}"
GODVIEW_PORT="${GODVIEW_PORT:-14000}"
TARGET_LAN_IP="${TARGET_LAN_IP:-}"
CORS_ORIGIN="${CORS_ORIGIN:-*}"
INCLUDE_CLIENT_BOT="${TELEMETRY_INCLUDE_CLIENT_BOT:-false}"
DEV_MODE=false
SKIP_BUILD=false

usage() {
  cat <<EOF
Cách dùng:
  $0 [tùy chọn]

Tùy chọn:
  --godview-ip <IP>      IP mạng LAN của Máy 3 (God-View SIEM) [Mặc định: ${GODVIEW_IP}]
  --godview-port <PORT>  Cổng God-View SIEM trên Máy 3         [Mặc định: ${GODVIEW_PORT}]
  --lan-ip <IP>          Gán thủ công IP LAN của Máy 1 (Target) (để trống = tự nhận diện)
  --port <PORT>          Cổng lắng nghe Target Server           [Mặc định: ${PORT}]
  --host <ADDR>          Địa chỉ bind                           [Mặc định: ${HOST}]
  --cors <ORIGIN>        Cấu hình CORS_ORIGIN                   [Mặc định: ${CORS_ORIGIN}]
  --include-client-bot   Đẩy cả traffic ClientBot lên God-View Telemetry
  --dev                  Chạy chế độ NestJS watch (start:dev)
  --skip-build           Bỏ qua bước build client/server nếu đã build sẵn
  -h, --help             Hiển thị trợ giúp
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --godview-ip)
      GODVIEW_IP="${2:?Thiếu giá trị cho --godview-ip}"
      shift 2
      ;;
    --godview-port)
      GODVIEW_PORT="${2:?Thiếu giá trị cho --godview-port}"
      shift 2
      ;;
    --lan-ip)
      TARGET_LAN_IP="${2:?Thiếu giá trị cho --lan-ip}"
      shift 2
      ;;
    --port)
      PORT="${2:?Thiếu giá trị cho --port}"
      shift 2
      ;;
    --host)
      HOST="${2:?Thiếu giá trị cho --host}"
      shift 2
      ;;
    --cors)
      CORS_ORIGIN="${2:?Thiếu giá trị cho --cors}"
      shift 2
      ;;
    --include-client-bot)
      INCLUDE_CLIENT_BOT="true"
      shift
      ;;
    --dev)
      DEV_MODE=true
      shift
      ;;
    --skip-build)
      SKIP_BUILD=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Tham số không hợp lệ: $1" >&2
      usage
      exit 1
      ;;
  esac
done

detect_lan_ip() {
  if command -v ip >/dev/null 2>&1; then
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}'
  elif command -v hostname >/dev/null 2>&1; then
    hostname -I 2>/dev/null | awk '{print $1}'
  fi
}

if [[ -z "${TARGET_LAN_IP}" ]]; then
  TARGET_LAN_IP="$(detect_lan_ip || true)"
  TARGET_LAN_IP="${TARGET_LAN_IP:-127.0.0.1}"
fi

GODVIEW_TELEMETRY_URL="http://${GODVIEW_IP}:${GODVIEW_PORT}/api/telemetry"
GODVIEW_HEALTH_URL="http://${GODVIEW_IP}:${GODVIEW_PORT}/api/health"

echo "======================================================================"
echo "  PBL4 - TARGET SERVER NATIVE LAN LAUNCHER (MÁY 1 — TASK F1-T3)"
echo "======================================================================"
echo "  Bind Address:        ${HOST}:${PORT}"
echo "  Machine 1 LAN IP:    ${TARGET_LAN_IP}"
echo "  Storefront URL:      http://${TARGET_LAN_IP}:${PORT}"
echo "  API & Swagger URL:   http://${TARGET_LAN_IP}:${PORT}/api/docs"
echo "  Health Endpoint:     http://${TARGET_LAN_IP}:${PORT}/api/system/health"
echo "  God-View Telemetry:  ${GODVIEW_TELEMETRY_URL}"
echo "  CORS Origin:         ${CORS_ORIGIN}"
echo "  Include ClientBot:   ${INCLUDE_CLIENT_BOT}"
echo "======================================================================"

# 1. Kiểm tra cổng mở trên máy thật
if command -v ss >/dev/null 2>&1 && ss -tln 2>/dev/null | grep -qE ":${PORT}\b"; then
  echo "[WARN] Cổng TCP ${PORT} hiện đang có tiến trình lắng nghe trên máy này."
  echo "       Nếu khởi động lỗi EADDRINUSE, hãy dừng tiến trình cũ hoặc đổi --port."
fi

if command -v ufw >/dev/null 2>&1; then
  if ufw status 2>/dev/null | grep -qi "Status: active"; then
    echo "[INFO] UFW đang bật. Đảm bảo đã mở cổng cho Máy 2 & Máy 3:"
    echo "       sudo ufw allow ${PORT}/tcp"
  fi
fi

# 2. Kiểm tra kết nối tới Máy 3 (God-View) trên mạng LAN (không chặn nếu Máy 3 chưa bật)
if command -v curl >/dev/null 2>&1; then
  if curl -fsS --max-time 2 "${GODVIEW_HEALTH_URL}" >/dev/null 2>&1; then
    echo "[OK]   Kết nối LAN tới Máy 3 (God-View ${GODVIEW_IP}:${GODVIEW_PORT}) thành công."
  else
    echo "[WARN] Chưa kết nối được Máy 3 (${GODVIEW_HEALTH_URL})."
    echo "       Target Server vẫn khởi chạy bình thường và sẽ tự đẩy Telemetry khi Máy 3 online."
  fi
fi

# 3. Cài đặt phụ thuộc & build client/server nếu cần
if [[ ! -d "${SERVER_DIR}/node_modules" ]]; then
  echo "[INFO] Cài đặt dependencies cho target-app/server..."
  npm --prefix "${SERVER_DIR}" ci
fi

if [[ "${SKIP_BUILD}" == "false" ]]; then
  if [[ -f "${CLIENT_DIR}/package.json" ]]; then
    if [[ ! -d "${CLIENT_DIR}/node_modules" ]]; then
      echo "[INFO] Cài đặt dependencies cho target-app/client..."
      npm --prefix "${CLIENT_DIR}" ci --ignore-scripts
    fi
    echo "[INFO] Build tài nguyên giao diện ElectroShop (target-app/client)..."
    npm --prefix "${CLIENT_DIR}" run build
  fi
fi

export HOST="${HOST}"
export PORT="${PORT}"
export TARGET_LAN_IP="${TARGET_LAN_IP}"
export CORS_ORIGIN="${CORS_ORIGIN}"
export GODVIEW_TELEMETRY_URL="${GODVIEW_TELEMETRY_URL}"
export TELEMETRY_INCLUDE_CLIENT_BOT="${INCLUDE_CLIENT_BOT}"
export DATABASE_PATH="${DATABASE_PATH:-./data/devsec.sqlite}"
export PUBLIC_FILES_DIR="${PUBLIC_FILES_DIR:-./data/public}"
export TARGET_CLIENT_DIR="${TARGET_CLIENT_DIR:-../client/dist}"

cd "${SERVER_DIR}"
if [[ "${DEV_MODE}" == "true" ]]; then
  echo "[INFO] Khởi chạy Target Server (NestJS start:dev) trên ${HOST}:${PORT}..."
  exec npm run start:dev
else
  if [[ "${SKIP_BUILD}" == "false" || ! -f "${SERVER_DIR}/dist/main.js" ]]; then
    echo "[INFO] Build NestJS Target Server..."
    npm run build
  fi
  echo "[INFO] Khởi chạy Target Server (Production) trên ${HOST}:${PORT}..."
  exec node dist/main.js
fi
