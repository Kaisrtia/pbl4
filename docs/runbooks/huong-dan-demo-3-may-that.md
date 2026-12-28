# Hướng Dẫn Nhanh Demo 3 Máy Thật Trên Mạng LAN (`develop-2`)

> **Nhánh chuẩn:** `develop-2` · **Yêu cầu chung:** `git`, **Node.js ≥ 22**, **Python 3.11+**. Cả 3 máy kết nối cùng 1 Wi-Fi / Hotspot LAN (tắt AP Isolation, `ping` thông nhau).

---

## 1. Quy hoạch 3 máy

| Máy | Vai trò | HĐH | Cổng | Ghi chú thông số |
| :--- | :--- | :--- | :--- | :--- |
| **M1** | **Target Server** (ElectroShop + Agents) | **Arch Linux** *(bắt buộc Linux)* | `18000`, `18080`, `22` | `IP_M1`, `MAC_M1`, `USER_M1` |
| **M2** | **Attacker Controller** | **Linux** *(khuyến nghị)* | `19090` | `IP_M2` |
| **M3** | **Monitor / God-View SIEM** (+ Client thật) | Linux / Windows | `4000` | `IP_M3`, `MAC_M3` |

Lấy IP & MAC trên Linux: `ip -br addr` · trên Windows: `ipconfig /all`.

Mở firewall (chỉ làm 1 lần, nếu máy có bật firewall):
- **M1 (Arch Linux):** nếu dùng `ufw`: `sudo ufw allow 18000/tcp && sudo ufw allow 18080/tcp && sudo ufw allow 22/tcp` *(nếu dùng `firewalld`: `sudo firewall-cmd --add-port={18000,18080,22}/tcp --permanent && sudo firewall-cmd --reload`; Arch mặc định không bật firewall thì bỏ qua)*
- **M2 (Linux/ufw):** `sudo ufw allow 19090/tcp`
- **M3 (Linux/ufw):** `sudo ufw allow 4000/tcp` *(Windows: mở Inbound TCP `4000`)*

---

## 2. Cài đặt & Build (chạy 1 lần sau `git pull origin develop-2`)

### Máy 3 — Monitor / God-View (`:4000`)
```bash
git pull origin develop-2
npm --prefix god-view/frontend ci --ignore-scripts && npm --prefix god-view/backend ci
npm --prefix god-view/frontend run build && npm --prefix god-view/backend run build
```

### Máy 1 — Target Server — Arch Linux (`:18000`, `:18080`)
```bash
# Cài gói hệ thống trên Arch Linux
sudo pacman -Syu --needed openssh python libpcap base-devel iproute2 iptables-nft curl
sudo systemctl enable --now sshd

# Bật LogLevel VERBOSE + SFTP audit để SSH Guard bắt được Key Fingerprint SHA256 & log đọc file SFTP thật
sudo mkdir -p /etc/ssh/sshd_config.d
grep -q 'sshd_config.d' /etc/ssh/sshd_config || echo "Include /etc/ssh/sshd_config.d/*.conf" | sudo tee -a /etc/ssh/sshd_config
printf "LogLevel VERBOSE\nSubsystem sftp internal-sftp -l INFO\n" | sudo tee /etc/ssh/sshd_config.d/99-pbl4-audit.conf
sudo systemctl reload sshd

# Cài dependencies & build
git pull origin develop-2
python3 -m venv .venv && .venv/bin/python -m pip install -r integration/requirements-packets.txt
rm -f target-app/server/data/devsec.sqlite*
npm --prefix target-app/client ci --ignore-scripts && npm --prefix target-app/server ci
npm --prefix target-app/client run build && npm --prefix target-app/server run build
```

### Máy 2 — Attacker (`:19090`)
```bash
git pull origin develop-2
python3 -m venv .venv && .venv/bin/python -m pip install -r attacker/requirements.txt
npm --prefix attacker ci --ignore-scripts && npm --prefix attacker/web ci --ignore-scripts
npm --prefix attacker run build:all

# Tạo SSH key demo (nếu chưa có) và nạp lên M1 để demo kịch bản lộ SSH key (S1)
ssh-keygen -t ed25519 -N "" -f ~/.ssh/pbl4_lab_key
ssh-copy-id -i ~/.ssh/pbl4_lab_key.pub <USER_M1>@<IP_M1>
```

Tạo file `attacker/.env` trên **Máy 2** và điền thông số thực tế (nhớ lưu `ATTACKER_API_TOKEN` ≥ 16 ký tự để đăng nhập UI `:19090` và truyền sang M3):
```env
ATTACKER_BIND=0.0.0.0
HACKER_API_PORT=19090
HACKER_IP=<IP_M2>
SERVER_IP=<IP_M1>
SERVER_PORT=18000
GODVIEW_IP=<IP_M3>
GODVIEW_BACKEND_PORT=4000
TARGET_SSH_PORT=22
LAB_SSH_USER=<USER_M1>
LAB_SSH_KEY_FILE=/home/<USER_M2>/.ssh/pbl4_lab_key
S2_CLIENT_IP=<IP_M3>
S2_INTERFACE=
S2_TARGET_MAC=<MAC_M1>
S2_CLIENT_MAC=<MAC_M3>
ATTACKER_API_TOKEN=<CHUOI_BI_MAT_IT_NHAT_16_KY_TU>
PYTHON_BIN=/home/<USER_M2>/pbl4/.venv/bin/python
```

---

## 3. Khởi chạy dịch vụ (đúng thứ tự M3 → M2 → M1)

### Bước 1 — Máy 3 (God-View SIEM)
```bash
# Linux / macOS
MONITOR_IP=<IP_M3> TARGET_IP=<IP_M1> CLIENT_IP=<IP_M3> ATTACKER_IP=<IP_M2> \
  LAB_ATTACKER_TOKEN=<TOKEN> npm --prefix god-view/backend start

# Windows PowerShell (tự build frontend nếu chưa có dist/)
.\scripts\start-monitor-win.ps1 -MonitorIp <IP_M3> -TargetIp <IP_M1> -AttackerIp <IP_M2>
```
Mở trình duyệt trên **M3**:
- Tab 1 (God-View): `http://<IP_M3>:4000` → bấm góc trên phải **`LAN CONFIG`** điền lại IP 3 máy nếu cần → bấm **`PROBE`**.
- Tab 2 (ElectroShop — đóng vai Client thật): `http://<IP_M1>:18000` *(tài khoản: `admin` / `admin` hoặc `engineer_user` / `pass123`)*.

### Bước 2 — Máy 2 (Attacker Controller)
Chạy tại **thư mục gốc repo** (`~/pbl4`):
```bash
sudo "$(command -v node)" attacker/dist/index.js
```
Mở `http://<IP_M2>:19090` → nhập `<TOKEN>` → bấm kết nối (đèn chuyển `OK`).

### Bước 3 — Máy 1 (Target Server & 3 Agents — mở 4 terminal tại thư mục gốc repo)
```bash
# Terminal 1: ElectroShop Target App (:18000)
bash scripts/start-target-lan.sh --skip-build --lan-ip <IP_M1> --godview-ip <IP_M3> --godview-port 4000 --port 18000

# Terminal 2: Host Telemetry Agent (/proc -> God-View)
python3 integration/lan_agent.py --godview-ip <IP_M3>

# Terminal 3: Defense Agent (:18080 — L1/L2 + NUD-EWMA ARP v3 + SSH Guard Audit)
sudo python3 integration/lan_defense.py \
  --target-ip <IP_M1> --peer-ip <IP_M2> --godview-ip <IP_M3> \
  --syn-filter --monitor-mac <MAC_M3> --ssh-user <USER_M1>

# Terminal 4: Packet Capture Agent (pcap -> God-View + chuyển tiếp ARP cho Defense Agent)
sudo .venv/bin/python integration/lan_packets.py \
  --target-ip <IP_M1> --peer-ip <IP_M2> --godview-ip <IP_M3> \
  --defense-agent-url http://<IP_M1>:18080
```

---

## 4. Pre-flight Check (trước khi bấm Demo)

1. Trên **M1**: `python3 integration/lan_agent.py --godview-ip <IP_M3> --check` → báo cả 3 máy `ONLINE`.
2. Trên **M3** (`:4000`): thanh heartbeat góc trên phải hiện **M1 · M2 · M3 đều xanh**, topology 3D/2D hiển thị đúng IP 3 máy.
3. Mở **Tab 2** (`http://<IP_M1>:18000`), bấm duyệt sản phẩm / đăng nhập → thấy hạt xanh chạy `Client → ElectroShop` và log `NORMAL` trên God-View.
4. Bấm nút **Reset Lab** (góc trên phải God-View) để đưa 3 khiên về trạng thái sạch (`OFF`).

---

## 5. Kịch bản Demo 5 phút (`S1 · S2 · S3`)

### 1. S1 — Lộ SSH Key, Forensic SIEM & Quét Backdoor (`L2 · OS`)
- **Pha chưa bật khiên (L2 OFF):**
  - Trên **M2**, chọn **`S1`**, tích checkbox **"Cài Backdoor demo"**, bấm **`LAUNCH`**.
  - Trên **M3**, mở tab **`SSH GUARD`** → thấy phiên SSH bị gắn nhãn `NON-WHITELIST`, Fingerprint SHA256, log lệnh SFTP/exec theo thời gian thực.
  - Bấm **`QUÉT BACKDOOR`** → phát hiện key lạ và cổng `:4444` → bấm **`THU HỒI KEY LẠ NÀY`**.
- **Pha phòng thủ (L2 ON):**
  - Bấm **`KILL & CHẶN SSH`** (hoặc bật khiên **L2** ở cột trái) → M2 chạy lại **`S1`** bị từ chối và ghi log đỏ bị chặn trên timeline.

### 2. S2 — ARP Spoofing / L2 MitM & NUD-EWMA ARP Defense (`L1 · Network`)
- **Pha chưa bật khiên (L1 OFF):**
  - Trên **M2**, chọn **`S2`**, bấm **`LAUNCH`**; đồng thời trên **M3** (Tab 2 ElectroShop) thao tác duyệt hàng / đăng nhập.
  - Trên **M3** (`:4000`), quan sát đường truyền bị bẻ góc qua `Adversary`, tab **`Inspector → ARP`** hiển thị điểm `ANOMALY` tăng, `SERVER: CONFLICT`, `CLIENT RISK: POSSIBLE MITM`, và tab **`MITM`** bắt được request HTTP.
- **Pha phòng thủ (L1 ON):**
  - Bật khiên **L1** (Static ARP + anti-spoof) → trạng thái chuyển `PROTECTED`, chạy lại **`S2`** bị chặn tại vành khiên xanh lá L1.

### 3. S3 — App-Layer DDoS & Biểu đồ Rate Limit / Blocked (`L3 · App`)
- **Pha chưa bật khiên (L3 OFF):**
  - Trên **M2**, chọn **`S3`**, bấm **`LAUNCH`**.
  - Trên **M3**, mở tab **`ANALYTICS`** → cột **`Allowed`** (xanh dương) tăng vọt; Tab 2 ElectroShop có thể chậm/503 quá tải.
- **Pha phòng thủ (L3 ON / Auto-Mitigation):**
  - Bật khiên **L3** (Token Bucket Rate Limit) và/hoặc bật **`AUTO MITIGATION`** ở cột trái → chạy lại **`S3`**.
  - Trên **M3 (`ANALYTICS`)**: biểu đồ 30s hiện rõ cột **`Rate Limited`** (vàng) và **`Blocked`** (xanh đậm); Tab 2 ElectroShop vẫn truy cập bình thường.

### 4. Kết thúc — Reset 1-Chạm
- Bấm nút **Reset Lab** (biểu tượng xoay góc trên phải God-View) → tự dừng worker M2, khôi phục `authorized_keys` gốc & bảng ARP/iptables trên M1, xóa log & tắt khiên trong vài giây.

---

## 6. Xử lý nhanh sự cố hay gặp

| Triệu chứng | Nguyên nhân & Cách xử lý |
| :--- | :--- |
| Vào `:19090` hiện `{"error":"Invalid API token"}` | Chưa build `attacker/web/dist` trên M2 → chạy `npm --prefix attacker/web ci --ignore-scripts && npm --prefix attacker run build:all` rồi restart. |
| Vào `:4000` hoặc `:18000` trắng / lỗi 404 | Thiếu `dist/` → chạy `npm run build` cho `god-view/frontend` (M3) hoặc `target-app/client` (M1). |
| Lỗi `Cannot find module '.../attacker/attacker/dist/index.js'` | Đang đứng trong `~/pbl4/attacker` → quay ra `cd ~/pbl4` hoặc chạy `sudo "$(command -v node)" dist/index.js`. |
| M3 không thấy Fingerprint SSH hoặc điểm ARP Anomaly | Kiểm tra M1 đã bật `LogLevel VERBOSE` cho `sshd` và `lan_packets.py` có truyền `--defense-agent-url http://<IP_M1>:18080`. |
