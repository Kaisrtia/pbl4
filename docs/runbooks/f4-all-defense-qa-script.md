# Kịch Bản Trình Diễn Live Demo 5 Phút & Bộ Q&A Phản Biện Hội Đồng (`F4-ALL`)

> **Mục tiêu:** Đồng bộ 100% kiến thức kỹ thuật, cách giải thích và quy trình phối hợp 3 laptop thật giữa **TV1 (Trần Thị Hạnh Nguyên — Monitor giữa)**, **TV2 (Lê Minh Trí — Attacker & Mạng/OS)** và **TV3 (Ngô Quốc Hoàng Trung — Target ElectroShop & L7)** trước hội đồng bảo vệ PBL4.

---

## 1. Bố Trí Vật Lý 3 Laptop Trước Hội Đồng

```text
   [BÊN TRÁI — MÁY 1]               [Ở GIỮA — MÁY 3]                 [BÊN PHẢI — MÁY 2]
   Target Server (Linux)       Monitor / God-View SIEM (Win)         Attacker Engine (Linux)
   Phụ trách: Hoàng Trung       Phụ trách: Hạnh Nguyên               Phụ trách: Minh Trí
   ───────────────────────      ─────────────────────────────        ───────────────────────
   • ElectroShop (:18000)       • God-View SIEM (:4000)              • Attacker Demo UI (:19090)
   • SQLite WAL + L3 Shield     • Thanh LAN Heartbeat 3 máy          • Attacker Controller (index.ts)
   • lan_agent.py (/proc)       • Topology + Kill Chain 5 bước       • Continuous L7 Runner
   • lan_defense.py (:18080)    • Live Packet Inspector + Rules      • Exfil Receiver (:9001)
   • lan_packets.py (pcap)      • Auto-Mitigation & IP Blocklist
   • Wireshark (bắt gói thật)
```

---

## 2. Kịch Bản Trình Diễn Live Demo 5 Phút (Phân Vai Từng Phút)

| Thời gian | Người nói & thao tác | Hành động trên 3 máy | Điểm nhấn cần chỉ cho Hội đồng |
| :--- | :--- | :--- | :--- |
| **0:00 – 0:45** | **Nguyên (Máy 3 giữa)** | Chỉ thanh **3-MACHINE LAN HEARTBEAT** (`ONLINE` cả 3 máy thật + IP thật, không chạy 1 máy Docker). Mở nhanh `LAN CONFIG` chỉ rõ IP động & **Monitor Whitelist**. | Chứng minh kiến trúc **3 máy vật lý cùng mạng LAN**; Máy 3 đứng giữa thu thập Telemetry từ Agent trên Máy 1 và sự kiện từ Máy 2. |
| **0:45 – 1:45** | **Trí (Máy 2) + Trung (Máy 1)** | **Trí** bấm **`Start Loop`** trên `Continuous Attack Loop` (`:19090`) chọn `S1–S6` + `+ L7 ElectroShop` (khi 3 lớp khiên đang TẮT).<br>**Trung** chiếu **Wireshark** trên Máy 1 thấy gói `ARP opcode 2`, `TCP [SYN]`, `TCP [RST]`, `HTTP POST /api/auth/login` có payload `admin' --`. | Giải thích **Threat Model** (ban đầu giả định quản trị viên cấu hình lỏng lẻo: mở cổng, chưa giới hạn `ulimit`, mã nguồn còn raw SQL) → hệ thống bị xâm nhập, Kill Chain chuyển đỏ `COMPROMISED`. |
| **1:45 – 2:45** | **Nguyên (Máy 3) + Trí (Máy 1 Wireshark)** | **Nguyên** chuyển sang tab **`PACKETS & RULES`**: chỉ quy trình **1. Đọc (`OBSERVED`) → 2. Phân tích (`FLAGGED`) → 3. Đánh chặn (`DROPPED`)**, bấm nút **`WS:`** copy filter trên **Live Packet Inspector**, chỉ bảng **12 Detection Rules** (ngưỡng cụ thể: `SYN_RECV >= 20`, `FD >= 55%`, `ARP mismatch`, `L7-SQLI-001`...). | Khẳng định **không giả lập API**: gói tin thật từ card mạng LAN được `packet_sniffer.py` (`Scapy`/`tcpdump`) đọc, đối chiếu 12 tập luật Rule-based rồi mới quyết định cảnh báo/chặn. |
| **2:45 – 3:55** | **Nguyên (Máy 3)** | 1) **Chặn Thủ công (`MANUAL`):** Bấm **`BLOCK <ATTACKER_IP>`** ngay trên Rule Alert → lệnh đẩy đồng bộ xuống **L1 `iptables PBL4_DYNAMIC_BLOCK`** (`:18080`) + **L3 App Ban** (`:18000`) → hiện nhãn **`MANUAL`**, sau đó bấm **`UNBLOCK`**.<br>2) **Chặn Tự động (`AUTO`):** Bật **`AUTO-MITIGATION: ON`** → đợt tấn công tiếp theo vượt ngưỡng, hệ thống tự bật khiên & ban IP với nhãn **`AUTO`**. | Thể hiện đủ 2 chế độ **Auto-Mitigation** và **Manual Control** như SOC thực tế; nhấn mạnh IP Máy 3 luôn nằm trong **Monitor Whitelist**. |
| **3:55 – 4:40** | **Trung (Máy 1) + Nguyên (Máy 3)** | **Tắt L1 & L2**, chỉ bật riêng **L3 Application Shield** (hoặc chạy `node scripts/verify-l3-defense-lan.mjs`) → các đòn SQLi, Command Injection, Path Traversal, Brute-force, Heavy DoS vẫn bị chặn sạch (`400/401/403/429`). | Chứng minh tư tưởng **Phòng thủ Đa lớp (Defense-in-Depth)**: tấn công tốc độ thấp lọt qua lớp Mạng (L1) vẫn bị lớp Ứng dụng (L3) phía trong chặn đứng. |
| **4:40 – 5:00** | **Nguyên (Máy 3)** | Bấm **`RESET LAB`** (1 chạm) → dừng vòng lặp trên Máy 2, xóa `iptables`/Blocklist/SQLite trên Máy 1, xóa Rule Alerts/Packets/Kill Chain trên Máy 3 trong **`< 3 giây`**. | Kết thúc gọn gàng, sẵn sàng chạy lại bất kỳ kịch bản nào hội đồng yêu cầu kiểm tra thêm. |

---

## 3. Bộ Câu Trả Lời Chuẩn Hóa Cho Hội Đồng (Cả 3 Thành Viên Trả Lời Nhất Quán)

### Câu 1: *"Tại sao Máy 3 (Monitor) không nằm giữa đường dây mạng mà vẫn quan sát được Máy 1 và Máy 2?"*
> **Trả lời chuẩn:** Máy 3 đóng vai trò **SIEM Center (God-View Hub)** theo mô hình **Agent-based Monitoring** giống trung tâm SOC thực tế (Wazuh/ELK/Splunk):
> - Trên **Máy 1 (Target Server)** cài 3 nguồn thu thập: `integration/lan_packets.py` (bắt metadata gói tin thật trên card mạng LAN bằng `libpcap`/`pcapy`), `integration/lan_agent.py` + `host_agent.py` (đọc trực tiếp nhân Linux `/proc/net/tcp`, `/proc/net/arp`, `/proc/[pid]/fd`, `cgroups v2`) và `TelemetryInterceptor` trong ứng dụng ElectroShop (bóc tách log HTTP L7).
> - Các Agent đẩy telemetry qua HTTP/JSON Schema v2 về Máy 3 (`:4000`). Máy 3 phân tích bằng **Detection Rules Engine**, trực quan hóa real-time và gửi lệnh điều khiển ngược về Máy 1 (`:18080` & `:18000`) khi cần chặn.

### Câu 2: *"Hệ thống các em là giả lập qua API hay bắt gói tin thật? Khác gì giữa chặn để đọc và chặn để loại bỏ?"*
> **Trả lời chuẩn:** Hệ thống bắt và xử lý **gói tin thật chạy qua mạng LAN vật lý**, đối chiếu trực tiếp bằng **Wireshark**:
> - Quy trình gồm 3 bước tách bạch trên tab `PACKETS & RULES`:
>   1. **Đọc / Intercept (`OBSERVED`):** `integration/lan_packets.py` bắt gói tin trên card mạng để đọc header/metadata và ghi log (lưu lượng vẫn đi qua bình thường, không làm gián đoạn người dùng hợp lệ).
>   2. **Phân tích (`FLAGGED`):** `DetectionRulesEngine` đối chiếu gói tin/chỉ số OS với **12 tập luật** để phân biệt lưu lượng hợp lệ và tấn công.
>   3. **Đánh chặn / Block (`DROPPED`):** Chỉ khi vượt ngưỡng luật (Auto-Mitigation) hoặc quản trị viên ra lệnh (Manual Block), hệ thống mới thực thi loại bỏ bằng `iptables DROP` (L1), giới hạn nhân Linux (L2) hoặc trả HTTP `400/401/403/429` (L3).

### Câu 3: *"Phân biệt giúp thầy khái niệm **Đa lớp (Multi-layer Defense)** và **Đa tầng (Multi-tier / OSI Layers)**?"*
> **Trả lời chuẩn:**
> - **Đa tầng (OSI Multi-layer / Protocol Stack):** Là kiến trúc phân chia chức năng truyền thông mạng theo mô hình chuẩn 7 tầng OSI (trong đề tài tác động trực tiếp vào **Tầng 2 Data Link** [ARP], **Tầng 3/4 Network-Transport** [IP/TCP SYN/RST], và **Tầng 7 Application** [HTTP/SQL]).
> - **Đa lớp phòng thủ (Defense-in-Depth / Multi-layer Defense):** Là chiến lược đặt **nhiều vòng bảo vệ độc lập nối tiếp nhau** (**Lớp 1 Mạng** `iptables`/Static ARP → **Lớp 2 Hệ điều hành** `tcp_syncookies`/`ulimit`/`cgroups` → **Lớp 3 Ứng dụng** Prepared Statements/Rate Limiting/Input Sanitization/L7 IP Ban). Nếu kẻ tấn công lách qua lớp ngoài (ví dụ Low-rate Brute-force 1 req/s hoặc SQLi hợp lệ về mặt TCP vượt qua L1), các lớp bên trong vẫn tiếp tục phát hiện và ngăn chặn.

### Câu 4: *"Làm sao hệ thống biết đó là tấn công? Có dùng AI không?"*
> **Trả lời chuẩn:** Nhóm triển khai nhất quán theo hướng **Rule-based Detection** minh bạch, có ngưỡng đo đạc định lượng rõ ràng với **12 luật** hiển thị công khai trên God-View (`L1-ARP-001` MAC mismatch, `L1-SYN-001` `SYN_RECV >= 20` hoặc `>= 25 SYN/5s`, `L1-RST-001` cờ TCP RST, `L2-FD-001` `open_fds/max_fds >= 55%`, `L2-PROC-001` tiến trình `/bin/sh`/`nc`, và 6 luật `L7-*-001` signature + rate limit). Nhóm **chưa tích hợp AI/ML** trong phiên bản hiện tại (tránh dùng hộp đen thiếu tập dữ liệu thực nghiệm) và đưa **AI Anomaly Detection** vào mục **Hướng phát triển** của báo cáo.

### Câu 5: *"Tại sao hệ thống mục tiêu lại dễ bị tấn công như vậy?"*
> **Trả lời chuẩn:** Theo **Threat Model (Giả định lỗ hổng)** của bài toán thực nghiệm, trạng thái ban đầu (khi tắt 3 lớp khiên) mô phỏng một hệ thống doanh nghiệp tồn tại **lỗi cấu hình quản trị (misconfiguration)** phổ biến: chưa khóa Static ARP & chưa giới hạn tốc độ SYN ở tường lửa, chưa cấu hình giới hạn File Descriptor (`ulimit -n`) & `tcp_syncookies`, và ứng dụng web còn đoạn mã nối chuỗi SQL/Shell chưa được vá. Khi bật 3 lớp phòng thủ, toàn bộ các lỗ hổng cấu hình này được bịt kín và kiểm chứng bằng số liệu trước/sau.

---

## 4. Checklist Kiểm Tra Trước Giờ Vào Hội Đồng (10 Phút Trước Bảo Vệ)

- [ ] Chạy tự động kiểm chứng liên thông trước: `node scripts/verify-f4-all-integration.mjs` (**6/6 PASS**).
- [ ] Cả 3 laptop cùng kết nối 1 Wi-Fi/Hotspot ổn định (dự phòng sẵn 4G Hotspot điện thoại nếu Wi-Fi trường chặn giao tiếp client-to-client / AP Isolation!).
- [ ] Máy 3 (Windows): Đã mở Inbound TCP Port `4000` trong Windows Defender Firewall và kiểm tra mở `http://<MONITOR_IP>:4000` từ trình duyệt Máy 1/Máy 2 được.
- [ ] Máy 1 (Linux): Làm theo [f4-t2-lan-runbook.md](file:///d:/Dev/SEM4/pbl4/docs/defense/f4-t2-lan-runbook.md) & chạy `python3 integration/lan_agent.py --godview-ip <MONITOR_IP> --check` đạt **PASS**; Wireshark đã chọn đúng card mạng LAN/Wi-Fi.
- [ ] Bấm thử **`RESET LAB`** 1 lần xác nhận đồng bộ 3 máy `< 3s` trước khi bắt đầu trình bày.
