# Hướng Dẫn Setup & Demo 3 Máy Thật Chung Mạng LAN Qua Hotspot (Từ Con Số 0)

> **Đối tượng sử dụng:** Dành cho cả 3 thành viên (**TV3 · Máy 1 Target**, **TV2 · Máy 2 Attacker**, **TV1 · Máy 3 Monitor / God-View**) khi mang 3 laptop kết nối chung **Hotspot Wi-Fi của thành viên trong nhóm** để demo thật **3 kịch bản (`S1 · S2 · S3`)** và **Phòng thủ 3 lớp (`L1 · L2 · L3`)**.  
> **Nhánh code chuẩn:** `develop-2` (cả 3 máy **bắt buộc** ở cùng commit mới nhất trên `origin/develop-2`).

---

## 1. Mô Hình Mạng Hotspot & Quy Hoạch 3 Máy

```text
                       [ĐIỆN THOẠI PHÁT HOTSPOT WI-FI]
                         (Gateway chung, VD: 192.168.43.1)
                       /                |                \
                      /                 |                 \
  [BÊN TRÁI — MÁY 1]            [Ở GIỮA — MÁY 3]            [BÊN PHẢI — MÁY 2]
  Target Server (Linux)     Monitor / God-View (Win/Linux)  Attacker Controller (Linux)
  ─────────────────────     ──────────────────────────────  ───────────────────────────
  • ElectroShop (:18000)    • God-View SIEM Hub (:4000)     • Attacker Lab UI (:19090)
  • OpenSSH Server (:22)    • Trình duyệt mở ElectroShop    • S1: SSH + SFTP đọc file
  • lan_agent.py (/proc)      (đóng vai Client hợp lệ)      • S2: ARP Spoofing (Scapy)
  • lan_defense.py (:18080) • 3-Machine Heartbeat & Rules   • S3: App DDoS (L7 Burst)
  • lan_packets.py (pcap)   • Điều khiển L1/L2/L3 & Reset
```

> **CẢNH BÁO QUAN TRỌNG VỀ HOTSPOT:**
> - **Bắt buộc phát Hotspot từ ĐIỆN THOẠI** của 1 thành viên (Android hoặc iPhone), sau đó **cả 3 laptop cùng kết nối vào Wi-Fi Hotspot đó**.
> - **Không dùng 1 trong 3 laptop demo làm máy phát Hotspot:** Worker **S2 (ARP Spoofing)** trong `attacker/scripts/arp_spoof.py` có bước kiểm tra an toàn bắt buộc 3 máy là 3 IP khác nhau, cùng subnet và **không máy nào trùng Default Gateway**. Nếu 1 trong 3 laptop là Gateway (vd Windows Mobile Hotspot `192.168.137.1`), S2 sẽ báo lỗi `S2 endpoints must not be the default gateway`.
> - Nếu điện thoại dùng iPhone, nhớ bật **Maximize Compatibility (Tương thích tối đa)** trong mục *Personal Hotspot* để các laptop Linux/Windows nhận Wi-Fi ổn định.
> - **Tắt tính năng MAC ngẫu nhiên** (*Random Hardware Addresses* trên Windows / *MAC Randomization* trên Linux NetworkManager) cho mạng Hotspot này để MAC của 3 máy không đổi giữa buổi demo.

| Máy | Vai trò | Hệ điều hành yêu cầu | Cổng dịch vụ |
| :--- | :--- | :--- | :--- |
| **Máy 1** | **Target Server** | **Linux** *(bắt buộc cho `iptables`, `/proc`, `libpcap`, `sshd`)* | `18000` (ElectroShop), `18080` (Defense Agent), `22` (SSH) |
| **Máy 2** | **Attacker** | **Linux** *(bắt buộc để chạy S2 ARP Spoofing thật qua `scapy`/`ip_forward`)* | `19090` (Attacker Controller UI) |
| **Máy 3** | **Monitor / God-View + Client** | **Windows** hoặc **Linux** | `4000` (God-View SIEM Hub & UI) |

### Bảng ghi chú thông số mạng sau khi cả 3 máy join Hotspot

| Biến trong hướng dẫn | Ý nghĩa | Ví dụ | Giá trị thực tế |
| :--- | :--- | :--- | :--- |
| `IP_M1` | IPv4 Wi-Fi của **Máy 1 (Target)** | `192.168.43.10` | `________________` |
| `IFACE_M1` | Tên card Wi-Fi của **Máy 1** | `wlan0` / `wlp2s0` | `________________` |
| `MAC_M1` | MAC card Wi-Fi **Máy 1** *(chữ thường, dấu `:`)* | `11:22:33:44:55:66` | `________________` |
| `USER_M1` | Tên user Linux sở hữu thư mục repo trên **Máy 1** | `trung` / `kaisrtia` | `________________` |
| `IP_M2` | IPv4 Wi-Fi của **Máy 2 (Attacker)** | `192.168.43.20` | `________________` |
| `IFACE_M2` | Tên card Wi-Fi của **Máy 2** | `wlan0` / `wlp3s0` | `________________` |
| `MAC_M2` | MAC card Wi-Fi **Máy 2** *(chữ thường, dấu `:`)* | `aa:bb:cc:dd:ee:11` | `________________` |
| `IP_M3` | IPv4 Wi-Fi của **Máy 3 (Monitor / Client)** | `192.168.43.30` | `________________` |
| `MAC_M3` | MAC card Wi-Fi **Máy 3** *(chữ thường, dấu `:`)* | `aa:bb:cc:dd:ee:ff` | `________________` |
| `GATEWAY` | IP Gateway của điện thoại phát Hotspot | `192.168.43.1` | `________________` |

---

## 2. Bước 0: Join Hotspot, Lấy IP/MAC, Kiểm Tra `ping` & Mở Firewall

### 2.1. Lấy IP, tên card mạng và MAC của từng máy
- **Trên Máy 1 & Máy 2 (Linux):**
  ```bash
  ip -4 addr show
  ip link show
  ip route show default
  ```
  - Ghi lại tên card Wi-Fi (`wlan0` / `wlp*`), địa chỉ `inet` (bỏ qua `127.0.0.1`, `docker0`), chuỗi `link/ether` (chữ thường), và IP Gateway ở dòng `default via ...`.
  - Xác nhận cả `IP_M1`, `IP_M2`, `IP_M3` đều cùng subnet và **không trùng `GATEWAY`**.

- **Trên Máy 3 (Windows PowerShell):**
  ```powershell
  ipconfig /all
  ```
  Tìm mục **Wireless LAN adapter Wi-Fi**:
  - `IPv4 Address` → ghi vào `IP_M3`.
  - `Physical Address` (vd `AA-BB-CC-DD-EE-FF`) → đổi thành **chữ thường** và thay `-` bằng `:` (`aa:bb:cc:dd:ee:ff`) → ghi vào `MAC_M3`.

### 2.2. Kiểm tra 3 máy thấy nhau trên Hotspot (BẮT BUỘC)
Từ **Máy 1**, chạy:
```bash
ping -c 2 <IP_M2>
ping -c 2 <IP_M3>
```
Từ **Máy 2**, chạy:
```bash
ping -c 2 <IP_M1>
ping -c 2 <IP_M3>
```
*(Nếu `ping` không thông, kiểm tra lại Firewall trên Windows — hoặc đổi sang điện thoại khác phát Hotspot nếu máy phát bật chặn client-to-client.)*

### 2.3. Mở Firewall trên cả 3 máy
- **Máy 3 (Windows — mở PowerShell với quyền *Run as Administrator*):**
  ```powershell
  New-NetFirewallRule -DisplayName "PBL4 God-View 4000" -Direction Inbound -LocalPort 4000 -Protocol TCP -Action Allow
  ```
  > Đồng thời đảm bảo Profile mạng của Hotspot trong Windows Settings là **Private** (không phải Public).  
  *(Nếu Máy 3 dùng Linux có UFW: `sudo ufw allow 4000/tcp`)*

- **Máy 1 (Linux — nếu đang bật UFW):**
  ```bash
  sudo ufw allow 18000/tcp && sudo ufw allow 18080/tcp && sudo ufw allow 22/tcp
  ```

- **Máy 2 (Linux — nếu đang bật UFW):**
  ```bash
  sudo ufw allow 19090/tcp
  ```

---

## 3. Bước 1: Đồng Bộ Code `develop-2` & Cài Môi Trường (Làm 1 Lần)

**Yêu cầu chung cả 3 máy:** `git`, **Node.js >= 22** (`node -v`), **Python 3.11+** (`python3 --version`).

### Lấy code mới nhất (chạy trên cả 3 máy)
- Nếu **chưa có repo**:
  ```bash
  git clone -b develop-2 https://github.com/Kaisrtia/pbl4.git
  cd pbl4
  ```
- Nếu **đã có repo**:
  ```bash
  git fetch origin
  git checkout develop-2
  git pull origin develop-2
  ```

---

### 3.1. Setup Máy 3 — Monitor / God-View SIEM
```bash
npm --prefix god-view/backend ci
```

---

### 3.2. Setup Máy 1 — Target Server (Linux)
1. **Cài gói hệ thống & OpenSSH Server** *(Ubuntu/Debian)*:
   ```bash
   sudo apt update && sudo apt install -y openssh-server python3-venv python3-dev libpcap-dev build-essential iproute2 iptables curl
   sudo systemctl enable --now ssh
   ```
   *(Khuyến nghị cài thêm `wireshark` để đối chiếu trực tiếp gói tin thật trên Máy 1.)*

2. **Tạo `.venv` cài `pcapy-ng` cho Live Packet Sniffer:**
   ```bash
   python3 -m venv .venv
   .venv/bin/python -m pip install -r integration/requirements-packets.txt
   ```

3. **Build ElectroShop (Client + Server):**
   ```bash
   npm --prefix target-app/client ci --ignore-scripts
   npm --prefix target-app/client run build
   npm --prefix target-app/server ci
   npm --prefix target-app/server run build
   ```

---

### 3.3. Setup Máy 2 — Attacker Controller (Linux)
1. **Cài gói mạng & Python venv** *(Ubuntu/Debian)*:
   ```bash
   sudo apt update && sudo apt install -y iproute2 iptables python3-venv openssh-client
   ```

2. **Tạo `.venv` cài `paramiko` + `scapy` và build Attacker Controller:**
   ```bash
   python3 -m venv .venv
   .venv/bin/python -m pip install -r attacker/requirements.txt
   npm --prefix attacker ci
   npm --prefix attacker run build
   ```

---

## 4. Bước 2: Cấu Hình SSH & `attacker/.env` Trên Máy 2 (Cho S1, S2, S3 Thật)

> **Lưu ý quan trọng:** Phải chạy **Attacker Controller thật** (`attacker/dist/index.js`) với file `attacker/.env` — **KHÔNG** dùng `demo.js` (chỉ là UI phát lại mô phỏng).

### 4.1. Thiết lập khóa SSH & `known_hosts` từ Máy 2 sang Máy 1
Chạy các lệnh sau trên **Máy 2** (thay `<USER_M1>` bằng tên user sở hữu repo trên Máy 1 — ví dụ `trung`, `kaisrtia` — để S1 đọc được mọi file trong repo mà không bị vướng quyền `/home/<user>`):

```bash
mkdir -p ~/.pbl4-secrets && chmod 700 ~/.pbl4-secrets

# 1. Tạo cặp khóa SSH dùng riêng cho lab (không passphrase)
ssh-keygen -t ed25519 -N "" -f ~/.pbl4-secrets/id_ed25519

# 2. Chép public key sang Máy 1 (nhập mật khẩu đăng nhập Máy 1 một lần)
ssh-copy-id -i ~/.pbl4-secrets/id_ed25519.pub <USER_M1>@<IP_M1>

# 3. Lưu host key của Máy 1 vào known_hosts (bắt buộc — Paramiko dùng RejectPolicy)
ssh-keyscan -H -p 22 <IP_M1> > ~/.pbl4-secrets/known_hosts
chmod 600 ~/.pbl4-secrets/id_ed25519 ~/.pbl4-secrets/known_hosts

# 4. Kiểm tra SSH + Python3 trên Máy 1 hoạt động không cần nhập mật khẩu
ssh -i ~/.pbl4-secrets/id_ed25519 -o UserKnownHostsFile=~/.pbl4-secrets/known_hosts <USER_M1>@<IP_M1> "python3 -V && pwd"
```
> Nếu đổi Hotspot làm `IP_M1` thay đổi, chỉ cần chạy lại bước 3 (`ssh-keyscan`) và cập nhật IP mới trong `attacker/.env`.

### 4.2. Tạo file `attacker/.env` trên Máy 2
Sinh token ngẫu nhiên trước:
```bash
python3 -c 'import secrets; print(secrets.token_hex(24))'
```
Copy mẫu và điền thông số thật vào `attacker/.env`:
```bash
cp attacker/.env.lan.example attacker/.env
```
Mở `attacker/.env` và điền đầy đủ (dùng đường dẫn tuyệt đối):
```env
ATTACKER_BIND=0.0.0.0
HACKER_API_PORT=19090
HACKER_IP=<IP_M2>
SERVER_IP=<IP_M1>
SERVER_PORT=18000
GODVIEW_IP=<IP_M3>
GODVIEW_BACKEND_PORT=4000

# S1: SSH + đọc file SFTP trên Máy 1
TARGET_SSH_PORT=22
LAB_SSH_USER=<USER_M1>
LAB_KNOWN_HOSTS=/home/<USER_M2>/.pbl4-secrets/known_hosts
LAB_SSH_KEY_FILE=/home/<USER_M2>/.pbl4-secrets/id_ed25519
LAB_SSH_PASSWORD_FILE=
# Khuyến nghị trỏ thẳng tới data/public trên Máy 1 để S1 dò tên file ngắn & đường dẫn tương đối chính xác 100%
TARGET_DOCS_DIR=/home/<USER_M1>/<DUONG_DAN_REPO>/target-app/server/data/public

# S2: ARP Spoofing thật (đầu độc ánh xạ IP_M3 trên bảng ARP của Máy 1)
S2_CLIENT_IP=<IP_M3>
S2_INTERFACE=<IFACE_M2>
S2_TARGET_MAC=<MAC_M1>
S2_CLIENT_MAC=<MAC_M3>

# Token đăng nhập giao diện Attacker (:19090) — dán chuỗi vừa sinh ở trên
ATTACKER_API_TOKEN=<TOKEN_48_KY_TU>
# Đường dẫn tuyệt đối tới Python trong .venv vừa cài paramiko + scapy
PYTHON_BIN=/home/<USER_M2>/<DUONG_DAN_REPO>/.venv/bin/python
```

---

## 5. Bước 3: Khởi Chạy Dịch Vụ Theo Đúng Thứ Tự (Máy 3 → Máy 2 → Máy 1)

> **Lưu ý thứ tự:** Bật **Máy 3 trước**, sau đó **Máy 2**, cuối cùng mới bật **Máy 1** để các Agent trên Máy 1 đồng bộ ngay cấu hình từ God-View (`/api/lan/config`).

### 5.1. Máy 3 — Monitor / God-View SIEM (`:4000`)

- **Windows (PowerShell tại thư mục gốc repo):**
  ```powershell
  .\scripts\start-monitor-win.ps1 -TargetIp <IP_M1> -AttackerIp <IP_M2> -MonitorIp <IP_M3>
  ```
- **Linux:**
  ```bash
  LAB_DEPLOYMENT_MODE=lan-3-machines HOST=0.0.0.0 PORT=4000 \
  MONITOR_IP=<IP_M3> TARGET_IP=<IP_M1> \
  TARGET_APP_URL=http://<IP_M1>:18000 TARGET_AGENT_URL=http://<IP_M1>:18080 \
  ATTACKER_IP=<IP_M2> ATTACKER_URL=http://<IP_M2>:19090 \
  npm --prefix god-view/backend start
  ```

**Thao tác ngay trên trình duyệt Máy 3:**
1. Mở **Tab 1:** `http://<IP_M3>:4000` (God-View SIEM Dashboard).
2. Bấm **LAN CONFIG** kiểm tra đúng `TARGET_IP=<IP_M1>`, `ATTACKER_IP=<IP_M2>`, `MONITOR_IP=<IP_M3>`, `TARGET_AGENT_URL=http://<IP_M1>:18080`, và **Monitor Whitelist** có `<IP_M3>` *(không chứa `<IP_M2>`)*.
3. Tạm để **AUTO-MITIGATION = OFF** trong lúc kiểm tra kết nối.

---

### 5.2. Máy 2 — Attacker Controller Thật (`:19090`)

Chạy với `sudo` trên **Máy 2 Linux** để worker S2 có quyền gửi gói ARP raw (`NET_RAW`) và tạm bật `ip_forward` + rule `FORWARD`:
```bash
sudo "$(command -v node)" attacker/dist/index.js
```

**Thao tác ngay trên trình duyệt Máy 2:**
1. Mở `http://<IP_M2>:19090`.
2. Dán `ATTACKER_API_TOKEN` vào ô trên thanh topbar → bấm nút **Connect** (biểu tượng ổ cắm) → badge trạng thái chuyển xanh **`OK`**.
3. Sau khi Máy 1 khởi chạy xong, bấm nút **Preflight** (biểu tượng radar) để xác nhận `target_ssh_reachable: true`, `target_http_reachable: true`, `known_hosts_present: true`, `credential_present: true`.

---

### 5.3. Máy 1 — Target Server & 3 Agents (Mở 4 Terminal)

> **Mẹo chống lỗi ARP trước khi bật Agent:** Trên Máy 1, chạy trước `ping -c 1 <IP_M3>` rồi kiểm tra `ip neigh show to <IP_M3> dev <IFACE_M1>` đã có đúng `<MAC_M3>` ở trạng thái `REACHABLE`/`STALE`.

#### Terminal 1 — ElectroShop Target Server (`:18000`)
- **Cách chuẩn (khuyến nghị — áp giới hạn CPU/RAM/nofile cho Khiên L2):**
  ```bash
  integration/start_limited_target.sh --host 0.0.0.0 --lan-ip <IP_M1> --godview-ip <IP_M3>
  ```
- **Cách dự phòng** *(nếu máy không có `systemd --user` session — **bắt buộc có `--godview-port 4000`**)*:
  ```bash
  ./scripts/start-target-lan.sh --skip-build --host 0.0.0.0 --lan-ip <IP_M1> --godview-ip <IP_M3> --godview-port 4000
  ```

#### Terminal 2 — Host Telemetry Agent (đọc `/proc/net/arp`, CPU, RAM, FD, `pstree` gửi về Máy 3)
Truyền `HOST_AGENT_PEER_MAC=<MAC_M3>` để God-View phát hiện chính xác khi bảng `/proc/net/arp` bị đầu độc ở S2:
```bash
HOST_AGENT_PEER_MAC=<MAC_M3> python3 integration/lan_agent.py --godview-ip <IP_M3>
```

#### Terminal 3 — Defense Control Agent (`:18080` — điều khiển L1 `iptables`/Static ARP & L2 `nofile`)
```bash
sudo python3 integration/lan_defense.py --target-ip <IP_M1> --peer-ip <IP_M2> --godview-ip <IP_M3> --syn-filter --monitor-mac <MAC_M3>
```
> **Lưu ý:** Khi mới khởi động với `--monitor-mac`, Agent tự ghim Static ARP ngay để xác minh baseline sạch. Trước khi vào phần demo tấn công (pha **Khiên TẮT**), nhớ bấm **RESET LAB** (hoặc tắt L1) trên God-View và kiểm tra `ip neigh show to <IP_M3> dev <IFACE_M1>` không còn `PERMANENT`.

#### Terminal 4 — Live Packet Sniffer (bắt gói tin thật `ARP` / `SSH` / `HTTP` từ card Wi-Fi)
```bash
sudo .venv/bin/python integration/lan_packets.py --target-ip <IP_M1> --peer-ip <IP_M2> --godview-ip <IP_M3>
```

---

## 6. Bước 4: Pre-flight Check (Kiểm Tra Liên Thông Trước Giờ Demo)

1. **Trên Máy 1**, mở 1 terminal phụ chạy:
   ```bash
   python3 integration/lan_agent.py --godview-ip <IP_M3> --check
   ```
   **Kỳ vọng:** Cả 3 máy (`target`, `attacker`, `monitor`) và `Host Telemetry Agent` đều báo **`ONLINE`**.
2. **Trên trình duyệt Máy 3:**
   - **Tab 1 (`http://<IP_M3>:4000`):** Thanh **3-MACHINE LAN HEARTBEAT** sáng xanh **`ONLINE`** cả 3 máy; tab **PACKETS & RULES** hiển thị **3 Detection Rules** (`L1-ARP-001`, `L1-SSH-001`, `L7-DOS-001`).
   - **Tab 2 (`http://<IP_M1>:18000`):** Mở được cửa hàng ElectroShop mượt mà (đóng vai Client hợp lệ).
3. **Trên trình duyệt Máy 2 (`http://<IP_M2>:19090`):** Bấm nút **Preflight** (radar) → cả 4 cờ đều `true`.
4. **Reset sạch trước khi bắt đầu trình diễn:** Bấm **`RESET LAB`** trên Máy 3 → xác nhận 3 khiên đều **TẮT** và bảng ARP trên Máy 1 (`ip neigh show to <IP_M3> dev <IFACE_M1>`) đang ở trạng thái động (`REACHABLE`/`STALE`, không còn `PERMANENT`).

---

## 7. Bước 5: Kịch Bản Demo 3 Kịch Bản Thật (`S1 · S2 · S3`) & Phòng Thủ 3 Lớp

### 0:00 – 0:45 · Giới thiệu hạ tầng 3 máy thật trên Hotspot
- **Máy 3 (Monitor):** Chỉ thanh **3-MACHINE LAN HEARTBEAT** (`ONLINE` cả 3 máy thật với IP Hotspot), mở **LAN CONFIG** chỉ **Monitor Whitelist** (`<IP_M3>`) và chỉ **3 Detection Rules** (`L1-SSH-001`, `L1-ARP-001`, `L7-DOS-001`).
- **Máy 3 (Tab ElectroShop):** Lướt nhanh cửa hàng `http://<IP_M1>:18000` → trên God-View xuất hiện lưu lượng bình thường màu xanh (`OBSERVED`).

### 0:45 – 2:00 · Kịch bản S1 — SSH tới Target Server & Đọc File qua SFTP (`L2 · OS`)
- **Pha 1 — Tấn công khi Khiên TẮT:**
  - Trên **Máy 2 (`:19090`)**, chọn **`S1 · SSH Server`** ở thanh bên trái.
  - Ở mục `Params`: nhập `hold_sec = 5`, `target_file = rd-confidential-hardware-blueprint.pdf` (hoặc nhập đường dẫn bất kỳ trên Máy 1 như `target-app/server/AGENTS.md`, `/etc/hostname`) → bấm **`LAUNCH`**.
  - **Kết quả trên Máy 2:** Tab **`File`** tự mở hiển thị nội dung file thật vừa trích xuất qua SFTP kèm `REMOTE PATH`, `SHA-256` và nút `Copy` / `Download`; các tab **`Log` / `Sent` / `Res`** ghi đầy đủ tiến trình từng bước (`1_SSH_BANNER` → `2_SSH_CONNECTED` → `3_FILE_EXTRACTED` → `4_SESSION_HOLD`).
  - **Kết quả trên Máy 3:** Luật **`L1-SSH-001`** nổ cảnh báo, Kill Chain báo **`COMPROMISED`**, Live Packet Inspector ghi nhận kết nối TCP cổng `22`.
- **Pha 2 — Phòng thủ (Chặn IP / Khiên L2):**
  - Trên **Máy 3**, bấm **`BLOCK <IP_M2>`** (chọn `L1 iptables` hoặc `Both`) — hoặc bật **AUTO-MITIGATION** — rồi chạy lại `S1` từ Máy 2 → kết nối SSH bị chặn cứng. Sau khi minh chứng xong, bấm **`UNBLOCK <IP_M2>`**.

### 2:00 – 3:30 · Kịch bản S2 — ARP Spoofing / L2 MitM (`L1 · Network`)
- **Pha 1 — Tấn công khi Khiên L1 TẮT:**
  - Xác nhận trên **Máy 1** trước khi bắn: `ip neigh show to <IP_M3> dev <IFACE_M1>` đang là `<MAC_M3>` (không có `PERMANENT`).
  - Trên **Máy 2**, chọn **`S2 · ARP Spoof`**, đặt `duration_sec = 8`, `interval_sec = 2`, `observe = 1` → bấm **`LAUNCH`**.
  - **Đối chiếu trực tiếp trong lúc S2 đang chạy:**
    - **Máy 1 (Terminal / Wireshark):** Chạy `ip neigh show to <IP_M3> dev <IFACE_M1>` thấy MAC của `<IP_M3>` bị đổi sang **`<MAC_M2>`**; Wireshark thấy gói ARP Reply giả mạo.
    - **Máy 3 (God-View):** Luật **`L1-ARP-001`** nổ cảnh báo, bảng ARP Cache báo đỏ **`SPOOFED`**.
  - Chờ S2 chạy hết `8s` (trạng thái **`COMPLETED`**) để worker tự gửi 6 gói ARP khôi phục `<MAC_M3>` cho Máy 1.
- **Pha 2 — Phòng thủ khi bật Khiên L1 (Static ARP):**
  - Trên **Máy 3**, bật **`L1 · NETWORK SHIELD`**.
  - Trên **Máy 1**, chạy `ip neigh show to <IP_M3> dev <IFACE_M1>` → xác nhận MAC đúng `<MAC_M3>` và có chữ **`PERMANENT`**.
  - Trên **Máy 2**, bấm **`LAUNCH`** chạy lại `S2` → Wireshark trên Máy 1 vẫn thấy gói ARP giả mạo bay tới, nhưng bảng ARP trên Máy 1 **giữ nguyên `PERMANENT <MAC_M3>`** và God-View báo **`BLOCKED`**. Đợi S2 kết thúc hoàn toàn.

### 3:30 – 4:45 · Kịch bản S3 — DDoS Tầng Ứng Dụng & Data-Plane 503 Overload (`L3 · App`)
- **Pha 1 — Tấn công khi Khiên L3 TẮT (tắt L1/L2 trước để chứng minh Defense-in-Depth độc lập):**
  - Trên **Máy 3**, mở song song **God-View** và **Tab ElectroShop** (`http://<IP_M1>:18000`).
  - Trên **Máy 2**, chọn **`S3 · App DDoS`** (`concurrency = 6`, `duration_sec = 8`, `interval_ms = 200`, `iterations = 80000`) → bấm **`LAUNCH`**.
  - **Kết quả:**
    - Trên **Tab ElectroShop (Máy 3)**: Khi bấm tải lại/lọc sản phẩm, giao diện hiển thị ngay trạng thái quá tải **HTTP 503 (`DATA_PLANE_OVERLOADED`)** do luồng nặng `GET /api/reports/analytics` chiếm dụng CPU.
    - Trong khi đó **Control-Plane của God-View vẫn sống 100%**, luật **`L7-DOS-001`** nổ cảnh báo và hiển thị gói HTTP bị đánh dấu `FLAGGED`.
- **Pha 2 — Phòng thủ khi bật Khiên L3 (Rate Limit & L7 Auto-Block):**
  - Trên **Máy 3**, bật **`L3 · APPLICATION SHIELD`** (có thể bật thêm **`AUTO-MITIGATION: ON`**).
  - Trên **Máy 2**, bấm **`LAUNCH`** chạy lại `S3` → xem ở tab **`Log` / `Res`** thấy request bị chặn sạch với **`HTTP 429` (Rate Limit)** / **`HTTP 403` (IP Blocklist)**.
  - Trên **Tab ElectroShop (Máy 3)**: tải lại/mua hàng bình thường, **không còn lỗi 503**.

### 4:45 – 5:00 · Reset Lab 1-Chạm
- Đảm bảo không còn run nào đang chạy trên Máy 2, sau đó bấm **`RESET LAB`** trên **Máy 3** → hệ thống dọn sạch `iptables`, Static ARP, L7 Blocklist, CSDL SQLite và đưa cả 3 máy về trạng thái sạch ban đầu.

### Bộ lọc Wireshark nhanh trên Máy 1 (để chiếu đối chiếu trực tiếp)
- **S1 (SSH cổng 22):** `tcp.port == 22 && ip.src == <IP_M2> && ip.dst == <IP_M1>`
- **S2 (ARP Reply giả mạo IP Máy 3):** `arp.opcode == 2 && arp.src.proto_ipv4 == <IP_M3> && arp.dst.proto_ipv4 == <IP_M1>`
- **S3 (HTTP DDoS `/api/reports/analytics`):** `ip.src == <IP_M2> && ip.dst == <IP_M1> && tcp.dstport == 18000 && tcp.len > 0`

---

## 8. Bước 6: Cách Dừng An Toàn & Xử Lý Lỗi Hay Gặp

### Thứ tự dừng sau buổi demo
1. Nhấn **`Ctrl+C`** ở terminal **Máy 2** trước (để dừng mọi run và khôi phục `ip_forward`/rule `FORWARD` nếu có).
2. Nhấn **`Ctrl+C`** lần lượt ở 4 terminal **Máy 1** *(**không** dùng `kill -9` để `lan_defense.py` tự gỡ sạch rule `iptables` và trả ARP về động)*.
3. Nhấn **`Ctrl+C`** ở **Máy 3 (Monitor)** sau cùng.

### Xử lý nhanh các lỗi hay gặp khi dùng Hotspot

| Lỗi gặp phải | Nguyên nhân & Cách xử lý ngay |
| :--- | :--- |
| S2 báo `S2 endpoints must not be the default gateway` | Đang dùng 1 trong 3 laptop phát Hotspot. **Đổi sang phát Hotspot bằng điện thoại** để cả 3 laptop đều là client ngang hàng. |
| S2 báo `S2 live MAC for ... differs from the configured baseline` | MAC ghi trong `attacker/.env` bị sai hoặc laptop đổi MAC ngẫu nhiên khi nối Hotspot. Chạy lại `ip link show` / `ipconfig /all`, tắt MAC Randomization và cập nhật `S2_TARGET_MAC`, `S2_CLIENT_MAC`. |
| S1 báo `Verified SSH known_hosts file is missing` hoặc lỗi host key | Chưa tạo `known_hosts` hoặc IP Máy 1 vừa đổi khi nối lại Hotspot. Chạy lại `ssh-keyscan -H -p 22 <IP_M1> > ~/.pbl4-secrets/known_hosts`. |
| S1 báo `FileNotFoundError` hoặc `PermissionError` khi đọc file | User `LAB_SSH_USER` không có quyền vào `/home/<USER_M1>` hoặc thiếu `TARGET_DOCS_DIR`. Đặt `LAB_SSH_USER=<USER_M1>` (user sở hữu repo) và khai báo đúng `TARGET_DOCS_DIR` trong `attacker/.env`. |
| Máy 1 / Máy 2 không đẩy được dữ liệu về Máy 3 (`:4000`) | Windows Firewall trên Máy 3 chặn cổng `4000` hoặc mạng Hotspot đang ở chế độ **Public**. Chạy lại lệnh `New-NetFirewallRule` bằng quyền Administrator và đổi Profile mạng sang **Private**. |
| `lan_defense.py` báo *Chưa có ARP động hợp lệ* hoặc *MAC khác MAC tin cậy* | Trên Máy 1 chạy `ping -c 1 <IP_M3>` rồi kiểm tra `ip neigh show to <IP_M3> dev <IFACE_M1>` để lấy đúng MAC chữ thường truyền vào `--monitor-mac`. |
| `lan_packets.py`, `lan_defense.py` (Máy 1) hoặc S2 (Máy 2) báo `PermissionError` | Thiếu quyền root — bắt buộc chạy có **`sudo`**. |
| ElectroShop chạy nhưng God-View không nhận telemetry L7 | Nếu dùng `scripts/start-target-lan.sh`, kiểm tra đã truyền **`--godview-port 4000`** chưa (mặc định của script là `14000`). |
| Đổi sang điện thoại Hotspot khác làm đổi IP cả 3 máy | Cập nhật IP mới vào **LAN CONFIG** trên Máy 3, sửa `attacker/.env` + chạy lại `ssh-keyscan` trên Máy 2, rồi khởi chạy lại các terminal trên Máy 1 & Máy 2. |
