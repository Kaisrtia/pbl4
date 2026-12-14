# Runbook Vận Hành & Trình Diễn Demo 3 Máy Thật Trên Mạng LAN (`F4-T2` / `F4-ALL`)

> **Bố trí hội đồng (theo góp ý giảng viên):**
> - **Bên trái — Máy 1 (`Target Server` · Linux):** Chạy ElectroShop + SQLite (`:18000`), `host_agent.py`, `defense_agent.py` (`:18080`), `packet_sniffer.py`, mở song song **Wireshark**.
> - **Ở giữa — Máy 3 (`Monitor / God-View SIEM` · Windows):** Chiếu màn hình trung tâm God-View (`http://<MONITOR_IP>:4000`) cho toàn bộ hội đồng quan sát real-time.
> - **Bên phải — Máy 2 (`Attacker` · Linux):** Chạy Attacker Controller & Continuous Attack Loop (`:19090`) + Continuous L7 Runner (`scripts/attack-l7.mjs`).

---

## Bước 1: Kết Nối Cùng Mạng LAN / Wi-Fi Hotspot & Lấy 3 Địa Chỉ IP Thật

Cả 3 laptop kết nối cùng 1 router Wi-Fi / LAN (hoặc Hotspot điện thoại), ghi nhận 3 IP thật:
- **Máy 1 (Target Linux):** `ip -4 addr show` → ví dụ `TARGET_IP=192.168.1.101`
- **Máy 2 (Attacker Linux):** `ip -4 addr show` → ví dụ `ATTACKER_IP=192.168.1.102`
- **Máy 3 (Monitor Windows):** `ipconfig` → ví dụ `MONITOR_IP=192.168.1.103`

---

## Bước 2: Khởi Chạy Từng Máy (Đúng Thứ Tự `Máy 3 → Máy 1 → Máy 2`)

### 2.1. Trên Máy 3 — Monitor / God-View (Windows PowerShell — Hạnh Nguyên)
```powershell
.\scripts\start-monitor-win.ps1 -TargetIp 192.168.1.101 -AttackerIp 192.168.1.102
```
- Mở trình duyệt tại `http://192.168.1.103:4000`.
- Nếu đổi mạng Wi-Fi ở phòng bảo vệ → bấm **`LAN CONFIG`** trên góc phải thanh **3-MACHINE LAN HEARTBEAT**, nhập IP mới và bấm **`SAVE & APPLY`** (không cần restart server).
- *(Lưu ý Windows Firewall: Mở Inbound TCP Port `4000` để Máy 1 & Máy 2 gửi Telemetry về).*

### 2.2. Trên Máy 1 — Target Server (Native Linux — Hoàng Trung + Minh Trí)
- **Terminal 1 (Ứng dụng ElectroShop + SQLite + L7 Rule Matcher trên `:18000`):**
  ```bash
  GODVIEW_IP=192.168.1.103 ./scripts/start-target-lan.sh
  ```
- **Terminal 2 (Bộ Agent Mạng & HĐH: `host_agent.py` + `defense_agent.py :18080` + `packet_sniffer.py`):**
  ```bash
  sudo MONITOR_IP=192.168.1.103 ATTACKER_IP=192.168.1.102 ./scripts/start-target-agent-lan.sh
  ```
- **Mở Wireshark** trên card mạng LAN/Wi-Fi của Máy 1 và dán filter tổng hợp từ [wireshark-filters-3machines.md](file:///d:/Dev/SEM4/pbl4/docs/runbooks/wireshark-filters-3machines.md).

### 2.3. Trên Máy 2 — Attacker (Native Linux — Minh Trí)
```bash
sudo TARGET_IP=192.168.1.101 MONITOR_IP=192.168.1.103 ./scripts/start-attacker-lan.sh
```
- Mở Web UI Attacker tại `http://192.168.1.102:19090`, nhập Token `pbl4-lan-attacker-token-2026` và bấm **Kết nối**.

---

## Bước 3: Kiểm Tra Thông Mạng 3 Máy Trước Khi Demo
Chạy trên Máy 1 hoặc Máy 2:
```bash
./scripts/check-lan-3machines.sh 192.168.1.101 192.168.1.102 192.168.1.103
```
Xác nhận trên thanh **3-MACHINE LAN HEARTBEAT** của God-View (Máy 3): cả 3 máy đều hiện **`ONLINE`** (màu xanh lá).

---

## Bước 4: Kịch Bản Trình Diễn Live Demo Trước Hội Đồng (5 Phút)

1. **Pha 1 — Tấn công liên tục khi TẮT phòng thủ (Threat Model: lỗi cấu hình ban đầu):**
   - Trên Máy 2 (Attacker `:19090`), bật **`Continuous Attack Loop`** (tích chọn `S1–S6` + `+ L7 ElectroShop`, delay `3s`) → bấm **`Start Loop`**.
   - Trên Máy 3 (Monitor đặt giữa):
     - Tab **`TOPOLOGY & DEFENSE`**: Hạt tấn công đỏ bắn liên tục sang Target, thanh **Kill Chain 5 giai đoạn** chuyển đỏ `COMPROMISED`.
     - Tab **`PACKETS & RULES`**: Bảng **Live Packet Inspector** hiển thị gói tin thật (`ARP`, `TCP SYN/RST`, `HTTP`), bấm nút **`WS:`** copy filter đối chiếu ngay trên **Wireshark** (chứng minh không giả lập API). Bảng **Rule Alerts** hiện chính xác `Rule ID`, `Observed` vs. `Threshold`.
2. **Pha 2 — Chặn Thủ Công (`MANUAL_ADMIN`) & Chặn Tự Động (`AUTO-MITIGATION`):**
   - **Thủ công:** Quản trị viên bấm trực tiếp **`BLOCK <ATTACKER_IP>`** ngay trên Rule Alert hoặc khung `ACTIVE IP BLOCKLIST` → God-View đẩy lệnh `iptables DROP` (L1) + `L7 IP Ban` (L3) xuống Máy 1 → lưu lượng tấn công bị chặn đứng, hiện nhãn **`MANUAL`**. Sau đó bấm **`UNBLOCK`** để chứng minh gỡ chặn tức thời.
   - **Tự động:** Bật công tắc **`AUTO-MITIGATION: ON`** → khi đợt tấn công kế tiếp vượt ngưỡng Detection Rule, God-View tự kích hoạt khiên & đưa IP kẻ tấn công vào Blocklist với nhãn **`AUTO`**.
3. **Pha 3 — Chứng minh Phòng thủ Đa lớp (Defense-in-Depth):**
   - Tắt L1/L2 (giả lập tấn công tốc độ thấp lọt qua lớp ngoài), bật riêng **L3 Application Shield** (hoặc chạy `node scripts/verify-l3-defense-lan.mjs`) → chứng minh lớp ứng dụng vẫn chặn sạch SQLi, Command Injection, Path Traversal, Brute-Force & Heavy DoS.
4. **Pha 4 — Reset Lab 1-Chạm 3 Máy (`< 3s SLA`):**
   - Bấm **`RESET LAB`** ở góc phải Topbar trên Máy 3 → đồng thời dừng vòng lặp trên Máy 2, xóa `iptables` + `L1/L2` + `SQLite` + `IP Blocklist` trên Máy 1 và xóa sạch trạng thái trên Máy 3 trong `< 3 giây`.
