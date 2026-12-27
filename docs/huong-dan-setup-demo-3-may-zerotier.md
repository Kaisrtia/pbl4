# Hướng Dẫn Setup & Demo 3 Máy Từ Xa Qua ZeroTier (A–Z)

> **Mục đích:** Hướng dẫn chi tiết từ con số 0 cho cả 3 thành viên làm việc **từ xa (khác nhà, khác mạng Internet)** nhưng vẫn kết nối thành **1 mạng LAN ảo Layer-2 (Ethernet) thật** bằng **ZeroTier**, chạy trọn vẹn hệ thống PBL4 mà **không cần sửa bất kỳ dòng code nào**.  
> **Nhánh code chuẩn:** `develop` (cả 3 máy **bắt buộc** đồng bộ cùng phiên bản code mới nhất trên `origin/develop`).

---

## 0. Tại Sao Chọn ZeroTier (Không Dùng Radmin VPN hay Tailscale)?

| Tiêu chí bắt buộc của dự án PBL4 | ZeroTier | Radmin VPN | Tailscale |
| :--- | :---: | :---: | :---: |
| Hỗ trợ cả **Linux (Máy 1)** & **Windows (Máy 2/3)** | ✅ Có | ❌ Chỉ Windows | ✅ Có |
| Dải IP thuộc chuẩn Private LAN RFC1918 (`10.x` / `172.16-31.x` / `192.168.x`) để qua `integration/lan_scope.py` | ✅ Có | ❌ Dùng `26.x.x.x` (bị chặn) | ❌ Dùng `100.64.x.x` (bị chặn) |
| Card mạng **Layer-2 Ethernet (`DLT_EN10MB`)** để `lan_packets.py` (`libpcap`) bắt gói | ✅ Có (`zt*`) | ❌ Không hỗ trợ Linux | ❌ Layer-3 TUN (`DLT_RAW`) |
| Có **MAC ảo & bảng ARP thật** để `lan_defense.py` (`--monitor-mac`, Static ARP) hoạt động | ✅ Có | ❌ Không hỗ trợ Linux | ❌ Không có ARP |

---

## 1. Kiến Trúc & Quy Hoạch IP ZeroTier Cho 3 Máy

```text
   [MÁY 1 — TARGET]                  [MÁY 3 — MONITOR]                 [MÁY 2 — ATTACKER]
   Linux (EndeavourOS / Ubuntu)      Windows / Linux                   Linux / Windows
   ────────────────────────────      ──────────────────────────        ─────────────────────────
   • ElectroShop Web+API (:18000)    • God-View SIEM (:4000)           • Attacker Demo UI (:19090)
   • lan_agent.py (/proc)            • 3-Machine LAN Heartbeat         • L7 CLI (attack-l7.mjs)
   • lan_defense.py (:18080)         • Live Packet Inspector + 12 Rules
   • lan_packets.py (pcap trên zt*)  • Auto-Mitigation & Reset 1-Chạm
              \                               |                                /
               └────────────── ZeroTier Virtual LAN (Layer 2) ────────────────┘
                               Ví dụ subnet: 192.168.192.0/24
```

### Bảng ghi chú thông số mạng ZeroTier (điền trước khi chạy)

> **Mẹo:** Trên trang quản trị `my.zerotier.com`, nhóm có thể gán cố định 3 IP đẹp như cột Ví dụ để mỗi lần demo không bị đổi IP!

| Biến trong hướng dẫn | Vai trò | Ví dụ đề xuất | Giá trị thực tế của nhóm |
| :--- | :--- | :---: | :--- |
| `NETWORK_ID` | Mã mạng ZeroTier (16 ký tự hex) | `8056c2e21c000001` | `____________________` |
| `IP_M1` | IP ZeroTier của **Máy 1 (Target — Linux)** | `192.168.192.10` | `____________________` |
| `IP_M2` | IP ZeroTier của **Máy 2 (Attacker)** | `192.168.192.20` | `____________________` |
| `IP_M3` | IP ZeroTier của **Máy 3 (Monitor / God-View)** | `192.168.192.30` | `____________________` |
| `MAC_M3` | **MAC card ZeroTier** của Máy 3 *(lấy từ `ip neigh` trên Máy 1 — **KHÔNG phải MAC Wi-Fi**)* | `aa:bb:cc:dd:ee:ff` | `____________________` |

---

## 2. Bước 1: Tạo Mạng LAN Ảo Trên ZeroTier (Chỉ 1 Người Làm)

1. Truy cập [https://my.zerotier.com](https://my.zerotier.com) và đăng ký / đăng nhập tài khoản miễn phí.
2. Bấm **Create A Network** → bấm vào mạng vừa tạo.
3. Trong mục **Settings**:
   - **Name:** Đặt tên dễ nhớ (ví dụ `PBL4-LAN-Demo`).
   - **Access Control:** Chọn **Private** *(mặc định — an toàn, chỉ máy được duyệt mới vào được)*.
   - **IPv4 Auto-Assign:** Chọn **Easy** → chọn 1 dải Private chuẩn, ví dụ **`192.168.192.*`** *(hoặc `10.147.20.*` — **bắt buộc** bắt đầu bằng `192.168.`, `10.`, hoặc `172.16`–`172.31`)*.
4. Copy **Network ID** (chuỗi 16 ký tự ở đầu trang) gửi vào nhóm chat cho cả 3 thành viên.

---

## 3. Bước 2: Cài Đặt ZeroTier & Join Mạng Trên Cả 3 Máy

### 3.1. Máy 1 (Target — Linux)

- **Nếu dùng EndeavourOS / Arch Linux:**
  ```bash
  sudo pacman -S --needed zerotier-one
  sudo systemctl enable --now zerotier-one
  sudo zerotier-cli join <NETWORK_ID>
  ```
- **Nếu dùng Ubuntu / Debian:**
  ```bash
  curl -s https://install.zerotier.com | sudo bash
  sudo systemctl enable --now zerotier-one
  sudo zerotier-cli join <NETWORK_ID>
  ```
- Kiểm tra đã gửi yêu cầu thành công (`200 join OK`):
  ```bash
  sudo zerotier-cli listnetworks
  ```

### 3.2. Máy 3 (Monitor — Windows) & Máy 2 (Attacker — Windows/Linux)

- **Trên Windows:**
  1. Tải bộ cài **ZeroTier One for Windows** tại [https://www.zerotier.com/download/](https://www.zerotier.com/download/) và cài đặt.
  2. Mở icon **ZeroTier** ở khay hệ thống (góc dưới bên phải Taskbar) → chọn **Join New Network...**
  3. Dán `<NETWORK_ID>` → bấm **Join**.
  4. *(Quan trọng)* Nếu Windows hiện bảng hỏi *"Do you want to allow your PC to be discoverable by other PCs and devices on this network?"* → chọn **Yes** (để Profile mạng ZeroTier là **Private**, không bị Windows Firewall chặn cứng).
- **Trên Linux (nếu Máy 2 hoặc Máy 3 chạy Linux):** Làm y hệt mục 3.1.

### 3.3. Duyệt (Authorize) 3 máy trên Web quản trị `my.zerotier.com`

1. Người tạo mạng quay lại trang cấu hình mạng tại `my.zerotier.com`, kéo xuống mục **Members** (chờ 5–10 giây hoặc F5 sẽ thấy 3 thiết bị xuất hiện).
2. Tick vào ô **Auth?** cho cả 3 thành viên và đặt **Short Name** (`May1-Target`, `May2-Attacker`, `May3-Monitor`) để dễ phân biệt.
3. *(Khuyến nghị)* Ở cột **Managed IPs** của từng máy, có thể bấm xóa IP ngẫu nhiên rồi gán cố định:
   - `May1-Target`: `192.168.192.10`
   - `May2-Attacker`: `192.168.192.20`
   - `May3-Monitor`: `192.168.192.30`
4. Chờ ~10–15 giây cho các máy nhận IP.

---

## 4. Bước 3: Kiểm Tra Thông Mạng, Mở Firewall & Lấy `MAC_M3` Chuẩn

### 4.1. Kiểm tra IP ZeroTier trên từng máy
- **Linux (Máy 1 / Máy 2):**
  ```bash
  ip -br -4 addr | grep zt
  ```
  Sẽ thấy 1 card mạng có tên dạng `ztXXXXXXXX` kèm IP `192.168.192.x/24`. Ghi lại tên card `ztXXXXXXXX` trên Máy 1 để mở Firewall ở bước 4.2.
- **Windows (Máy 3 / Máy 2 — PowerShell):**
  ```powershell
  Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like "*ZeroTier*" } | Format-Table InterfaceAlias, IPAddress, PrefixLength
  ```

### 4.2. Mở Firewall cho mạng ZeroTier (BẮT BUỘC)

- **Máy 1 (EndeavourOS / Arch dùng `firewalld`):**
  ```bash
  # Thay <TEN_CARD_ZT> bằng tên card zt... vừa xem ở bước 4.1
  sudo firewall-cmd --zone=public --add-interface=<TEN_CARD_ZT>
  sudo firewall-cmd --zone=public --add-port=18000/tcp --add-port=18080/tcp --add-port=22/tcp

  # Kiểm tra lại (phải thấy zt... trong interfaces và 18000/tcp, 18080/tcp trong ports)
  firewall-cmd --zone=public --list-all
  ```
  *(Muốn lưu vĩnh viễn qua lần restart máy, chạy thêm `--permanent` cho 2 lệnh trên rồi `sudo firewall-cmd --reload`.)*

- **Máy 1 (nếu dùng Ubuntu/Debian bật `ufw`):**
  ```bash
  sudo ufw allow 18000/tcp && sudo ufw allow 18080/tcp && sudo ufw allow 22/tcp
  ```

- **Máy 3 (Windows — mở PowerShell bằng quyền *Run as Administrator*):**
  ```powershell
  # Đặt mạng ZeroTier về Private Profile
  Get-NetConnectionProfile | Where-Object { $_.InterfaceAlias -like "*ZeroTier*" } | Set-NetConnectionProfile -NetworkCategory Private

  # Mở cổng 4000 cho God-View SIEM và cho phép Ping (ICMPv4)
  New-NetFirewallRule -DisplayName "PBL4 God-View 4000" -Direction Inbound -LocalPort 4000 -Protocol TCP -Action Allow
  New-NetFirewallRule -DisplayName "PBL4 Allow ICMPv4 Ping" -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Allow
  ```
  *(Nếu Máy 3 dùng Linux có `ufw`: `sudo ufw allow 4000/tcp`.)*

- **Máy 2 (Attacker — cổng `19090`):**
  - Windows PowerShell (Admin):
    ```powershell
    Get-NetConnectionProfile | Where-Object { $_.InterfaceAlias -like "*ZeroTier*" } | Set-NetConnectionProfile -NetworkCategory Private
    New-NetFirewallRule -DisplayName "PBL4 Attacker 19090" -Direction Inbound -LocalPort 19090 -Protocol TCP -Action Allow
    ```
  - Linux (`ufw`): `sudo ufw allow 19090/tcp`
  - Linux (`firewalld`): `sudo firewall-cmd --zone=public --add-interface=<TEN_CARD_ZT> && sudo firewall-cmd --zone=public --add-port=19090/tcp`

### 4.3. Kiểm tra Ping thông 3 máy & lấy đúng `MAC_M3`
Trên **Máy 1 (Linux)**, chạy:
```bash
ping -c 3 <IP_M3>
ping -c 3 <IP_M2>
```
Cả hai lệnh phải có phản hồi (`0% packet loss`). Sau đó lấy **đúng địa chỉ MAC ZeroTier của Máy 3** trực tiếp từ bảng ARP trên Máy 1:
```bash
ip neigh show <IP_M3>
```
Ví dụ kết quả:
```text
192.168.192.30 dev ztXXXXXXXX lladdr 4e:12:34:56:78:9a REACHABLE
```
→ Chuỗi sau `lladdr` (`4e:12:34:56:78:9a`) chính là **`MAC_M3`** chính xác 100% để truyền vào `lan_defense.py`.

> **Lưu ý quan trọng:** KHÔNG lấy MAC của card Wi-Fi thật trên Máy 3 vì card ảo ZeroTier dùng một địa chỉ MAC ảo riêng! Luôn lấy MAC từ `ip neigh show <IP_M3>` trên Máy 1 sau khi `ping`.

---

## 5. Bước 4: Cài Đặt & Build Code (Làm 1 Lần Trên Từng Máy)

**Yêu cầu chung:** `git`, **Node.js >= 22** (`node -v`), **Python 3.11+** (`python3 --version`).

### Đồng bộ code mới nhất (chạy trên cả 3 máy)
```bash
# Nếu chưa clone:
git clone -b develop https://github.com/Kaisrtia/pbl4.git
cd pbl4

# Nếu đã có repo:
git checkout develop
git pull origin develop
```

### Setup riêng từng máy
- **Máy 3 (Monitor / God-View):**
  ```bash
  npm --prefix god-view/backend ci
  ```
- **Máy 2 (Attacker):**
  ```bash
  npm --prefix attacker ci
  npm --prefix attacker run build
  ```
- **Máy 1 (Target — Linux):**
  1. Cài gói hệ thống *(bỏ qua nếu đã cài)*:
     - **EndeavourOS / Arch:** `sudo pacman -S --needed python libpcap base-devel iproute2 iptables curl`
     - **Ubuntu / Debian:** `sudo apt update && sudo apt install -y python3-venv python3-dev libpcap-dev build-essential iproute2 iptables curl`
  2. Tạo `.venv` và cài `pcapy-ng`:
     ```bash
     python3 -m venv .venv
     .venv/bin/python -m pip install -r integration/requirements-packets.txt
     ```
  3. Build ElectroShop (Client + Server):
     ```bash
     npm --prefix target-app/client ci --ignore-scripts
     npm --prefix target-app/client run build
     npm --prefix target-app/server ci
     npm --prefix target-app/server run build
     ```
  4. *(Tùy chọn nếu test SSH S1)* Bật SSH server:
     ```bash
     sudo systemctl start sshd
     ```

---

## 6. Bước 5: Khởi Chạy Hệ Thống Theo Đúng Thứ Tự (Máy 3 → Máy 2 → Máy 1)

> **Bắt buộc đúng thứ tự:** Bật **Máy 3** trước → **Máy 2** → **Máy 1** sau cùng để các Agent trên Máy 1 đọc được `/api/lan/config` từ God-View.  
> **Thay toàn bộ `<IP_M1>`, `<IP_M2>`, `<IP_M3>`, `<MAC_M3>` bằng IP & MAC ZeroTier ở Bước 1 & Bước 3.**

### 6.1. Khởi chạy Máy 3 — Monitor / God-View SIEM (`:4000`)

- **Trên Windows (PowerShell):** *(Bắt buộc truyền rõ `-MonitorIp <IP_M3>` để script không tự nhận nhầm IP Wi-Fi!)*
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
1. Mở **`http://<IP_M3>:4000`**.
2. Bấm **LAN CONFIG** kiểm tra đúng 3 IP ZeroTier (`TARGET_IP`, `ATTACKER_IP`, `MONITOR_IP`), `TARGET_AGENT_URL` là `http://<IP_M1>:18080`, và **Monitor Whitelist** có `<IP_M3>` *(không chứa `<IP_M2>`)*. Bấm **Save** nếu vừa chỉnh.
3. Để tạm **AUTO-MITIGATION = OFF** trong lúc test kết nối ban đầu.

---

### 6.2. Khởi chạy Máy 2 — Attacker (`:19090`)

- **Terminal 1 — Mở Attacker Demo UI (`S1, S2, S3, S5`, đồng bộ Reset 1-chạm từ Máy 3):**
  - **Linux / macOS:**
    ```bash
    DEMO_IP=<IP_M2> GODVIEW_IP=<IP_M3> node attacker/dist/demo.js
    ```
  - **Windows (PowerShell):**
    ```powershell
    $env:DEMO_IP="<IP_M2>"; $env:GODVIEW_IP="<IP_M3>"; node attacker/dist/demo.js
    ```
  - Mở trình duyệt trên Máy 2 tại: **`http://<IP_M2>:19090`**.

- **Terminal 2 — Mở sẵn tại thư mục gốc dự án** để chạy các đòn tấn công L7 thật (`node scripts/attack-l7.mjs ...`) khi demo.

---

### 6.3. Khởi chạy Máy 1 — Target Server & 3 Agents (Mở 4 Terminal)

*(Chạy trước `ping -c 1 <IP_M3>` để đảm bảo mục ARP của Máy 3 đang `REACHABLE`.)*

- **Terminal 1 — ElectroShop Target Server (`:18000`, Web Client + API, có giới hạn L2):**
  ```bash
  integration/start_limited_target.sh --host <IP_M1> --lan-ip <IP_M1> --godview-ip <IP_M3>
  ```
  *(Dự phòng nếu không có `systemd --user`: `./scripts/start-target-lan.sh --skip-build --host 0.0.0.0 --lan-ip <IP_M1> --godview-ip <IP_M3> --godview-port 4000`)*

- **Terminal 2 — Host Telemetry Agent (gửi CPU, RAM, FD, `pstree` về Máy 3):**
  ```bash
  python3 integration/lan_agent.py --godview-ip <IP_M3>
  ```

- **Terminal 3 — Defense Control Agent (`:18080`, cần `sudo` — quản lý L1 `iptables`/Static ARP & L2):**
  ```bash
  sudo python3 integration/lan_defense.py --target-ip <IP_M1> --peer-ip <IP_M2> --godview-ip <IP_M3> --syn-filter --monitor-mac <MAC_M3>
  ```

- **Terminal 4 — Live Packet Sniffer (cần `sudo` — bắt metadata gói tin thật trên card `zt*`):**
  ```bash
  sudo .venv/bin/python integration/lan_packets.py --target-ip <IP_M1> --peer-ip <IP_M2> --godview-ip <IP_M3>
  ```

---

## 7. Bước 6: Kiểm Tra Liên Thông Toàn Hệ Thống (Pre-flight Check)

1. **Trên Máy 1**, mở 1 terminal phụ chạy:
   ```bash
   python3 integration/lan_agent.py --godview-ip <IP_M3> --check
   ```
   **Kỳ vọng:** Tất cả dịch vụ đều báo **`ONLINE`**:
   - `target <IP_M1> · ONLINE` (`ElectroShop App`, `Host Telemetry Agent`, `Defense / Packet Agent`)
   - `attacker <IP_M2> · ONLINE` (`Attacker Control API`)
   - `monitor <IP_M3> · ONLINE` (`God-View SIEM Hub`, `Dashboard WebSocket`)

2. **Kiểm tra mở Web trên trình duyệt:**
   - **Web Client ElectroShop (mở từ Máy 1, Máy 2 hoặc Máy 3):** `http://<IP_M1>:18000` *(đăng nhập thử: `engineer_user` / `pass123`)*.
   - **God-View SIEM (Máy 3):** `http://<IP_M3>:4000` → thanh **3-MACHINE LAN HEARTBEAT** sáng xanh **`ONLINE`** cả 3 máy; tab **PACKETS & RULES → LIVE PACKET INSPECTOR** nhảy gói tin thật khi Máy 2 truy cập ElectroShop.
   - **Attacker Demo UI (Máy 2):** `http://<IP_M2>:19090`.

3. **Test nhanh tấn công L7 từ Terminal 2 của Máy 2:**
   ```bash
   # Chạy so sánh 2 vòng (Khiên L3 TẮT vs BẬT)
   node scripts/attack-l7.mjs --demo --target http://<IP_M1>:18000

   # Hoặc bắn tấn công liên tục để demo trực quan (Ctrl+C để dừng)
   node scripts/attack-l7.mjs --continuous --target http://<IP_M1>:18000 --scenarios sqli,dos --speed normal
   ```

4. **Test Reset 1-Chạm:** Bấm nút **`RESET LAB`** trên góc phải God-View (Máy 3) → kiểm tra dừng vòng lặp Máy 2, gỡ rule `iptables` / blocklist / DB trên Máy 1 và làm sạch màn hình trong `< 3 giây`.

---

## 8. Dừng Hệ Thống An Toàn & Xử Lý Lỗi Thường Gặp Khi Dùng ZeroTier

### Cách dừng sau khi chạy xong
1. Nhấn **`Ctrl+C`** lần lượt ở các terminal trên **Máy 2** và **Máy 1** trước *(không dùng `kill -9` để `lan_defense.py` tự gỡ sạch rule `iptables` và trả ARP về trạng thái động)*.
2. Nhấn **`Ctrl+C`** dừng **Máy 3 (Monitor)** sau cùng.
3. *(Tùy chọn)* Khi không dùng ZeroTier nữa có thể rời mạng tạm hoặc tắt service (`sudo systemctl stop zerotier-one` trên Linux / Quit ZeroTier trên Windows).

### Bảng xử lý nhanh các lỗi hay gặp

| Lỗi gặp phải | Nguyên nhân & Cách khắc phục |
| :--- | :--- |
| `ping` không thông qua IP ZeroTier | 1) Kiểm tra 3 máy đã được tick **Auth?** trên `my.zerotier.com` chưa.<br>2) Kiểm tra Firewall trên Windows (đã đổi mạng ZeroTier sang **Private** và mở ICMP/port chưa) hoặc `firewalld` trên Linux (đã `add-interface` card `zt*` chưa). |
| `lan_scope.py` báo *Target phải là địa chỉ cục bộ cùng subnet với Máy 2 và Máy 3* | Một máy đang truyền nhầm IP Wi-Fi thay vì IP ZeroTier, hoặc cả 3 máy chưa cùng dải subnet `192.168.192.0/24` trên `my.zerotier.com`. |
| `lan_scope.py` báo *Địa chỉ ba máy không khớp với God-View* | Mở **LAN CONFIG** trên Máy 3 (`http://<IP_M3>:4000`), kiểm tra `TARGET_IP`, `ATTACKER_IP`, `MONITOR_IP` đã khớp 100% với 3 IP ZeroTier và bấm **Save** trước khi bật Agent trên Máy 1. |
| `lan_defense.py` báo *MAC hiện tại khác MAC tin cậy* hoặc *Chưa có ARP động hợp lệ* | Chạy `ping -c 1 <IP_M3>` rồi `ip neigh show <IP_M3>` trên Máy 1 để lấy đúng **MAC card ZeroTier** (chữ thường, dấu `:`), truyền vào `--monitor-mac`. |
| Máy 3 Windows bật `start-monitor-win.ps1` nhưng hiện IP Wi-Fi thay vì IP ZeroTier | Phải truyền rõ tham số `-MonitorIp <IP_M3>` khi chạy `.\scripts\start-monitor-win.ps1`. |
| Độ trễ mạng qua ZeroTier hơi cao (> 100ms) | Bình thường khi 2 máy đi qua máy chủ relay ZeroTier (do NAT đối xứng); vẫn đủ mượt cho toàn bộ demo L7, Packet Sniffer, Block/Unblock, Heartbeat. Đợi 15–30s ZeroTier thường tự thiết lập kết nối P2P trực tiếp giảm ping xuống 10–30ms. |
| Muốn đối chiếu gói tin bằng Wireshark trên Máy 1 | Chọn bắt gói trên card **`ztXXXXXXXX`** (không chọn `wlan0`) và dùng đúng bộ lọc copy từ nút **`WS:`** trên God-View. |
