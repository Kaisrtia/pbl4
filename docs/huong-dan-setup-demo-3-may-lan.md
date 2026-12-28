# Hướng Dẫn Setup & Demo 3 Máy Thật Trên Cùng Mạng LAN / Wi-Fi (Từ Con Số 0)

> **Đối tượng sử dụng:** Dành cho cả 3 thành viên (TV1 · Máy 3 Monitor, TV2 · Máy 2 Attacker & Agent L1/L2, TV3 · Máy 1 Target ElectroShop) khi mang 3 laptop kết nối cùng một mạng Wi-Fi / Hotspot LAN và chưa cài đặt hay chạy dịch vụ gì.  
> **Nhánh code chuẩn:** `develop` (cả 3 máy **bắt buộc** ở cùng phiên bản code mới nhất trên `origin/develop`).

---

## 1. Quy Hoạch 3 Máy & Bố Trí Chỗ Ngồi

```text
  [BÊN TRÁI — MÁY 1]              [Ở GIỮA — MÁY 3]                 [BÊN PHẢI — MÁY 2]
  Target Server (Linux)       Monitor / God-View SIEM (Win/Linux)  Attacker (Linux/Win)
  ─────────────────────       ──────────────────────────────────   ────────────────────
  • ElectroShop (:18000)      • God-View SIEM Hub & UI (:4000)     • Attacker Demo UI (:19090)
  • lan_agent.py (/proc)      • Thanh 3-Machine LAN Heartbeat      • L7 Attack CLI (attack-l7.mjs)
  • lan_defense.py (:18080)   • Live Packet Inspector + 12 Rules
  • lan_packets.py (pcap)     • Auto-Mitigation & Blocklist
  • Wireshark (tùy chọn)      • Reset Lab 1-Chạm
```

| Máy | Vai trò | Hệ điều hành yêu cầu | Cổng dịch vụ |
| :--- | :--- | :--- | :--- |
| **Máy 1** | **Target Server** | **Linux** *(bắt buộc cho `iptables`, `/proc`, `libpcap`)* | `18000` (ElectroShop), `18080` (Defense Agent), `22` (SSH) |
| **Máy 2** | **Attacker** | Linux *(khuyến nghị)* hoặc Windows/macOS có Node.js | `19090` (Attacker Demo UI) |
| **Máy 3** | **Monitor / God-View** | Windows hoặc Linux | `4000` (God-View SIEM Hub & UI) |

### Bảng ghi chú thông số mạng trước khi chạy (điền giá trị thật của nhóm)

| Biến trong hướng dẫn | Ý nghĩa | Ví dụ | Giá trị thực tế của nhóm |
| :--- | :--- | :--- | :--- |
| `IP_M1` | IPv4 LAN/Wi-Fi của **Máy 1 (Target)** | `192.168.1.10` | `________________` |
| `IP_M2` | IPv4 LAN/Wi-Fi của **Máy 2 (Attacker)** | `192.168.1.20` | `________________` |
| `IP_M3` | IPv4 LAN/Wi-Fi của **Máy 3 (Monitor)** | `192.168.1.30` | `________________` |
| `MAC_M3` | Địa chỉ MAC card Wi-Fi/LAN của **Máy 3** *(chữ thường, dấu `:`)* | `aa:bb:cc:dd:ee:ff` | `________________` |

---

## 2. Bước 0: Kiểm Tra Mạng LAN, Lấy IP + MAC & Mở Firewall

### 2.1. Lấy IP của cả 3 máy và MAC của Máy 3
- **Trên Linux:**
  ```bash
  ip -4 addr show
  ```
  Lấy địa chỉ IPv4 ở card Wi-Fi (thường là `wlan0` / `wlp*`) hoặc Ethernet (`eth0` / `enp*`), bỏ qua `127.0.0.1` và `docker0`.
  *(Nếu Máy 3 dùng Linux, chạy thêm `ip link show` để lấy chuỗi `link/ether` làm `MAC_M3`.)*

- **Trên Windows (PowerShell — thường là Máy 3):**
  ```powershell
  ipconfig /all
  ```
  Tìm mục **Wireless LAN adapter Wi-Fi** (hoặc **Ethernet adapter**):
  - `IPv4 Address` → ghi vào `IP_M3`.
  - `Physical Address` (ví dụ `AA-BB-CC-DD-EE-FF`) → đổi thành chữ thường và thay `-` bằng `:` (`aa:bb:cc:dd:ee:ff`) → ghi vào `MAC_M3`.

### 2.2. Kiểm tra 3 máy có thấy nhau không (QUAN TRỌNG)
Từ **Máy 1**, chạy:
```bash
ping -c 2 <IP_M3>
ping -c 2 <IP_M2>
```
> **Cảnh báo AP Isolation:** Nếu cả 3 máy vào cùng 1 Wi-Fi (đặc biệt là Wi-Fi trường học / quán cà phê) nhưng `ping` không thông (`Request timed out` / `Destination Host Unreachable`), mạng Wi-Fi đó đang bật **Client/AP Isolation**. Hãy **phát Hotspot 4G từ 1 điện thoại** và kết nối cả 3 máy vào Hotspot đó!

### 2.3. Mở Firewall trên các máy
- **Máy 3 (Windows — mở PowerShell bằng quyền *Run as Administrator*):**
  ```powershell
  New-NetFirewallRule -DisplayName "PBL4 God-View 4000" -Direction Inbound -LocalPort 4000 -Protocol TCP -Action Allow
  ```
  *(Nếu Máy 3 là Linux đang bật UFW: `sudo ufw allow 4000/tcp`)*

- **Máy 1 (Linux — nếu đang bật UFW):**
  ```bash
  sudo ufw allow 18000/tcp && sudo ufw allow 18080/tcp && sudo ufw allow 22/tcp
  ```

- **Máy 2 (Linux — nếu đang bật UFW):**
  ```bash
  sudo ufw allow 19090/tcp
  ```

---

## 3. Bước 1: Cài Đặt Môi Trường & Build Code (Làm 1 Lần Trên Từng Máy)

**Yêu cầu chung trên cả 3 máy:** `git`, **Node.js >= 22** (`node -v`), **Python 3.11+** (`python3 --version`).

### Lấy code mới nhất (chạy trên cả 3 máy)
- Nếu máy **chưa có repo**:
  ```bash
  git clone -b develop https://github.com/Kaisrtia/pbl4.git
  cd pbl4
  ```
- Nếu máy **đã có repo**:
  ```bash
  git checkout develop
  git pull origin develop
  ```

---

### Setup riêng cho Máy 3 (Monitor / God-View)
```bash
npm --prefix god-view/backend ci
```

---

### Setup riêng cho Máy 2 (Attacker)
```bash
npm --prefix attacker ci
npm --prefix attacker run build
```

---

### Setup riêng cho Máy 1 (Target Server — Linux)
1. **Cài các gói hệ thống cần thiết** *(Ubuntu/Debian)*:
   ```bash
   sudo apt update && sudo apt install -y python3-venv python3-dev libpcap-dev build-essential iproute2 iptables curl
   ```
   *(Khuyến nghị cài thêm `wireshark` nếu muốn chiếu đối chiếu gói tin trực tiếp trên Máy 1.)*

2. **Tạo môi trường ảo Python `.venv` và cài `pcapy-ng` (cho Live Packet Sniffer):**
   ```bash
   python3 -m venv .venv
   .venv/bin/python -m pip install -r integration/requirements-packets.txt
   ```

3. **Build ứng dụng ElectroShop (Client + Server):**
   ```bash
   npm --prefix target-app/client ci --ignore-scripts
   npm --prefix target-app/client run build
   npm --prefix target-app/server ci
   npm --prefix target-app/server run build
   ```

---

## 4. Bước 2: Khởi Chạy Dịch Vụ Theo Đúng Thứ Tự (Máy 3 → Máy 2 → Máy 1)

> **Lưu ý thứ tự:** Bắt buộc bật **Máy 3 trước**, sau đó **Máy 2**, cuối cùng mới bật **Máy 1** để các Agent trên Máy 1 đồng bộ được cấu hình từ God-View (`/api/lan/config`).

### 4.1. Khởi chạy Máy 3 — Monitor / God-View SIEM (`:4000`)

- **Trên Windows (PowerShell):**
  ```powershell
  .\scripts\start-monitor-win.ps1 -TargetIp <IP_M1> -AttackerIp <IP_M2> -MonitorIp <IP_M3>
  ```
- **Trên Linux:**
  ```bash
  LAB_DEPLOYMENT_MODE=lan-3-machines HOST=0.0.0.0 PORT=4000 \
  MONITOR_IP=<IP_M3> TARGET_IP=<IP_M1> \
  TARGET_APP_URL=http://<IP_M1>:18000 TARGET_AGENT_URL=http://<IP_M1>:18080 \
  ATTACKER_IP=<IP_M2> ATTACKER_URL=http://<IP_M2>:19090 \
  npm --prefix god-view/backend start
  ```

**Thao tác ngay trên trình duyệt Máy 3:**
1. Mở `http://<IP_M3>:4000`.
2. Bấm **LAN CONFIG** để xác nhận đúng `TARGET_IP`, `ATTACKER_IP`, `MONITOR_IP`, `TARGET_AGENT_URL` (`:18080`) và **Monitor Whitelist** có `<IP_M3>` *(không chứa `<IP_M2>`)*.
3. Tạm để công tắc **AUTO-MITIGATION = OFF** trong lúc kiểm tra kết nối.

---

### 4.2. Khởi chạy Máy 2 — Attacker (`:19090`)

- **Terminal 1 — Mở Attacker Controller thật (`S1, S2, S3`, đồng bộ lệnh Reset từ Máy 3):**
  Cấu hình file `attacker/.env` từ `attacker/.env.lan.example` (đặt `HACKER_API_PORT=19090`, `HACKER_IP=<IP_M2>`, `SERVER_IP=<IP_M1>`, `GODVIEW_IP=<IP_M3>`), rồi chạy:
  ```bash
  node attacker/dist/index.js
  ```
  Mở trình duyệt trên Máy 2 tại: `http://<IP_M2>:19090`.
- **Terminal 2 — Chuẩn bị sẵn cửa sổ dòng lệnh tại thư mục `pbl4/`** để chạy tấn công L7 thật (`scripts/attack-l7.mjs`) ở Bước 4.

---

### 4.3. Khởi chạy Máy 1 — Target Server & 3 Agents (Mở 4 Terminal)

> **Mẹo chống lỗi ARP trước khi bật Agent:** Trên Máy 1, chạy trước `ping -c 1 <IP_M3>` để bảng ARP có sẵn mục động của Máy 3 khớp với `<MAC_M3>`.

#### Terminal 1 — ElectroShop Target Server (`:18000`)
- **Cách chuẩn (khuyến nghị — áp giới hạn CPU/RAM/nofile cho L2):**
  ```bash
  integration/start_limited_target.sh --host <IP_M1> --lan-ip <IP_M1> --godview-ip <IP_M3>
  ```
- **Cách dự phòng** *(nếu máy không có `systemd --user` session — **bắt buộc có `--godview-port 4000`**)*:
  ```bash
  ./scripts/start-target-lan.sh --skip-build --host 0.0.0.0 --lan-ip <IP_M1> --godview-ip <IP_M3> --godview-port 4000
  ```

#### Terminal 2 — Host Telemetry Agent (gửi CPU, RAM, FD, `pstree` về Máy 3 mỗi 5s)
```bash
python3 integration/lan_agent.py --godview-ip <IP_M3>
```

#### Terminal 3 — Defense Control Agent (`:18080` — quản lý L1 `iptables`/Static ARP & L2 `nofile`)
```bash
sudo python3 integration/lan_defense.py --target-ip <IP_M1> --peer-ip <IP_M2> --godview-ip <IP_M3> --syn-filter --monitor-mac <MAC_M3>
```

#### Terminal 4 — Live Packet Sniffer (bắt metadata gói tin thật từ card mạng LAN)
```bash
sudo .venv/bin/python integration/lan_packets.py --target-ip <IP_M1> --peer-ip <IP_M2> --godview-ip <IP_M3>
```

---

## 5. Bước 3: Kiểm Tra Liên Thông 3 Máy (Pre-flight Check)

Chạy kiểm tra nhanh trước khi trình diễn:

1. **Trên Máy 1**, mở 1 terminal phụ chạy:
   ```bash
   python3 integration/lan_agent.py --godview-ip <IP_M3> --check
   ```
   **Kỳ vọng:** Cả 3 vai trò (`target`, `attacker`, `monitor`) và dịch vụ `Host Telemetry Agent` đều báo **`ONLINE`**.
2. **Trên trình duyệt Máy 2**, truy cập thử `http://<IP_M1>:18000` (phải mở được cửa hàng ElectroShop).
3. **Trên trình duyệt Máy 3 (`http://<IP_M3>:4000`):**
   - Thanh **3-MACHINE LAN HEARTBEAT** sáng xanh **`ONLINE`** cả 3 máy.
   - Mở tab **PACKETS & RULES → LIVE PACKET INSPECTOR** thấy gói tin thật (`TCP`/`HTTP`) từ `<IP_M2>` → `<IP_M1>` nhảy lên ngay.
4. **Thử Reset Lab:** Bấm **`RESET LAB`** 1 lần trên Máy 3, đảm bảo hệ thống dọn sạch cả 3 máy trong **`< 3 giây`**.

---

## 6. Bước 4: Kịch Bản Demo 5 Phút Trên 3 Máy

| Thời gian | Người thực hiện | Thao tác cụ thể | Kết quả cần chỉ ra |
| :--- | :--- | :--- | :--- |
| **0:00 – 0:45** | **Máy 3 (Monitor)** | Chỉ thanh **3-MACHINE LAN HEARTBEAT** (`ONLINE` cả 3 máy thật + IP thật). Mở nhanh **LAN CONFIG** chỉ IP động & **Monitor Whitelist**. | Chứng minh triển khai thật trên 3 máy LAN, không chạy gộp Docker 1 máy. |
| **0:45 – 1:45** | **Máy 2 (Attacker)** + **Máy 1** | Đảm bảo **3 lớp Khiên đang TẮT**.<br>1) Trên trình duyệt Máy 2 (`:19090`): bấm **Bắt đầu** chạy vòng lặp `S1, S2, S3, S5`.<br>2) Trên Terminal 2 Máy 2, bắn tấn công L7 thật liên tục:<br>`node scripts/attack-l7.mjs --continuous --target http://<IP_M1>:18000 --scenarios sqli,dos --speed normal`<br>*(Nếu có mở Wireshark trên Máy 1 thì chiếu song song gói tin thật).* | Trên Máy 3: hạt gói đỏ bay sang Target, Kill Chain chuyển đỏ **`COMPROMISED`**, cảnh báo L7 nhảy liên tục. |
| **1:45 – 2:45** | **Máy 3 (Monitor)** + **Máy 1** | Chuyển tab **PACKETS & RULES**: chỉ 3 bước **Đọc (`OBSERVED`) → Phân tích (`FLAGGED`) → Đánh chặn (`DROPPED`)**, chỉ bảng **12 Detection Rules**.<br>Bấm nút **`WS:`** trên Live Packet Inspector để copy filter đối chiếu Wireshark trên Máy 1. | Khẳng định bắt gói tin thật từ card mạng (`libpcap`) và phát hiện bằng tập luật minh bạch. |
| **2:45 – 3:55** | **Máy 3 (Monitor)** + **Máy 2** | **1) Chặn Thủ công (`MANUAL`):** Bấm **`BLOCK <IP_M2>`** (chọn L1 `iptables` hoặc Both). Từ Máy 2 mở lại `http://<IP_M1>:18000` bị chặn cứng; trên Máy 1 kiểm tra `sudo iptables -nvL INPUT` thấy bộ đếm rule `pbl4-tv2-ban` tăng → bấm **`UNBLOCK`**.<br>**2) Chặn Tự động (`AUTO`):** Bật **`AUTO-MITIGATION: ON`** → đợt tấn công tiếp theo vượt ngưỡng, hệ thống tự ban `<IP_M2>` với nhãn **`AUTO`**. | Thể hiện đủ 2 chế độ **Manual Control** & **Auto-Mitigation**, đồng thời Máy 3 không bị tự chặn nhờ Whitelist. |
| **3:55 – 4:40** | **Máy 3** + **Máy 2** | Gỡ chặn `<IP_M2>`, **tắt L1 & L2**, chỉ bật riêng **L3 Application Shield**. Trên Terminal 2 Máy 2 chạy:<br>`node scripts/attack-l7.mjs --demo --target http://<IP_M1>:18000` | Chứng minh **Phòng thủ Đa lớp (Defense-in-Depth)**: đòn SQLi & Heavy CPU DoS lọt qua mạng vẫn bị L3 chặn sạch (`400/401/429`). |
| **4:40 – 5:00** | **Máy 3 (Monitor)** | Bấm **`RESET LAB`** (1 chạm). | Dừng vòng lặp Máy 2, gỡ `iptables`/Blocklist/SQLite trên Máy 1, làm sạch màn hình Máy 3 trong **`< 3 giây`**. |

### Bộ lọc Wireshark nhanh trên Máy 1 (để đối chiếu trực tiếp)
- **Gói HTTP tới ElectroShop:** `ip.src == <IP_M2> && ip.dst == <IP_M1> && tcp.dstport == 18000 && tcp.len > 0`
- **Gói TCP SYN:** `ip.src == <IP_M2> && ip.dst == <IP_M1> && tcp.flags.syn == 1`
- **Gói ARP:** `arp.src.proto_ipv4 == <IP_M2> && arp.dst.proto_ipv4 == <IP_M1>`

---

## 7. Cách Dừng An Toàn & Xử Lý Lỗi Thường Gặp

### Cách dừng sau khi demo xong
- Nhấn **`Ctrl+C`** lần lượt ở các terminal trên **Máy 2** và **Máy 1** trước *(không dùng `kill -9` để `lan_defense.py` tự gỡ sạch rule `iptables` và trả ARP về động)*.
- Dừng **Máy 3 (Monitor)** sau cùng.

### Xử lý nhanh các lỗi hay gặp

| Lỗi gặp phải | Nguyên nhân & Cách xử lý ngay |
| :--- | :--- |
| 3 máy cùng Wi-Fi nhưng `ping` không thông | Wi-Fi chặn giao tiếp giữa các máy (*AP Isolation*). Chuyển cả 3 máy sang **Hotspot 4G điện thoại**. |
| Máy 1/Máy 2 không gửi được dữ liệu về Máy 3 (`:4000`) | Windows Firewall trên Máy 3 chặn cổng `4000`. Chạy lại lệnh `New-NetFirewallRule` ở Mục 2.3 bằng quyền Administrator, hoặc kiểm tra Profile mạng Windows đang để **Private** thay vì Public. |
| `lan_defense.py` báo *Chưa có ARP động hợp lệ* hoặc *MAC khác MAC tin cậy* | Trên Máy 1 chạy `ping -c 1 <IP_M3>` rồi kiểm tra `ip neigh show <IP_M3>` để lấy đúng MAC chữ thường truyền vào `--monitor-mac`. |
| `lan_packets.py` hoặc `lan_defense.py` báo `PermissionError` / không sửa được `iptables` | Thiếu quyền root — bắt buộc chạy có **`sudo`**. |
| ElectroShop chạy nhưng God-View không nhận telemetry L7 | Nếu chạy trực tiếp `scripts/start-target-lan.sh`, kiểm tra xem đã truyền **`--godview-port 4000`** chưa (mặc định của script là `14000`). |
| Đổi sang mạng Wi-Fi/Hotspot khác làm thay đổi IP | Mở **LAN CONFIG** trên Máy 3 cập nhật 3 IP mới → `Ctrl+C` các terminal trên Máy 1 & Máy 2 rồi khởi chạy lại với IP mới. |
