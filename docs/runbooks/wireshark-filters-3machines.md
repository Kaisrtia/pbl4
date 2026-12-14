# Bộ Wireshark Display Filter Đối Chiếu Thực Tế Trên 3 Máy LAN (`F2-T2`)

> **Mục đích:** Mở song song **Wireshark** trên Máy 1 (Target Server) hoặc Máy 3 (Monitor) trong buổi bảo vệ hội đồng để chứng minh hệ thống bắt và phân tích **gói tin thật đi qua mạng LAN** (theo quy trình **Đọc → Phân tích → Đánh chặn**), đối chiếu 1-1 với bảng **Live Packet Inspector** trên God-View SIEM.
>
> Thay `<TARGET_IP>`, `<ATTACKER_IP>`, `<MONITOR_IP>` bằng IP thật trên mạng LAN (mặc định tham chiếu: Target `192.168.1.101`, Attacker `192.168.1.102`, Monitor `192.168.1.103`).

---

## 1. Bộ Lọc Theo Từng Kịch Bản Mạng & HĐH (`S1`–`S6` — TV2)

| Kịch bản | Rule ID trên God-View | Tầng OSI / Lớp | Wireshark Display Filter | Dấu hiệu cần chỉ cho Hội đồng |
| :--- | :--- | :--- | :--- | :--- |
| **`S1` — SSH Chain** | `L1-SSH-001` | OSI L4 / L1 | `tcp.port == 22 && ip.src == <ATTACKER_IP>` | Bắt tay TCP 3 bước + trao đổi khóa SSH thật vào cổng `22` của Máy 1. |
| **`S2` — TCP SYN Flood** | `L1-SYN-001` | OSI L4 / L1 | `tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 18000` | Hàng loạt gói `[SYN]` không hoàn tất bắt tay `ACK`; khi bật Khiên L1 (`iptables SYN_FLOOD_LIMIT`), lưu lượng `SYN-ACK` giảm hẳn và gói vượt ngưỡng bị `DROP`. |
| **`S3` — FD Exhaustion (`lsof`)** | `L2-FD-001` | OS / L2 | `tcp.port == 22 && ip.addr == <ATTACKER_IP>` *(kết hợp xem `lsof` trên Target & Gauge trên God-View)* | Kèm theo kiểm chứng người dùng hợp lệ (`http && ip.src == <MONITOR_IP>`) gặp lỗi/timeout khi `FD` cạn kiệt. |
| **`S4` — Data Exfiltration** | `L7-EXFIL-001` | OSI L7 / L3 | `tcp.port == 9001 && ip.dst == <ATTACKER_IP>` | Gói tin HTTP POST truyền dữ liệu từ Máy 1 ngược về cổng Receiver `:9001` của Máy 2 kèm SHA-256. |
| **`S5` — ARP Spoofing (MitM)** | `L1-ARP-001` | OSI L2 / L1 | `arp.opcode == 2` *(hoặc `arp && (arp.src.proto_ipv4 == <TARGET_IP> \|\| arp.src.proto_ipv4 == <ATTACKER_IP>)`)* | Gói **ARP Reply (opcode 2)** giả mạo gắn MAC của Máy 2 cho IP của Máy 1/Client; Wireshark báo `Duplicate IP address configured`. |
| **`S6` — TCP RST Injection** | `L1-RST-001` | OSI L4 / L1 | `tcp.flags.reset == 1 && tcp.port == 18000` | Gói TCP mang cờ **`[RST]`** tiêm vào phiên đang `ESTABLISHED` làm ngắt kết nối ngay lập tức. |

---

## 2. Bộ Lọc Theo Các Đòn Tấn Công Tầng Ứng Dụng L7 (TV3 — ElectroShop `:18000`)

| Kịch bản L7 | Rule ID trên God-View | Wireshark Display Filter | Dấu hiệu cần chỉ cho Hội đồng |
| :--- | :--- | :--- | :--- |
| **SQL Injection** | `L7-SQLI-001` | `http.request && tcp.dstport == 18000 && http.request.uri contains "/api/auth/login"` | Mở **Follow → HTTP Stream** thấy rõ JSON payload `admin' --`; khi tắt L3 trả `200 OK` + JWT, khi bật L3 trả `401 Unauthorized`. |
| **Brute-Force Login** | `L7-BRUTE-001` | `http && tcp.port == 18000 && (http.request.uri contains "/auth/login" \|\| http.response.code == 429)` | Chuỗi `POST /api/auth/login` liên tiếp; khi bật L3 Rate Limit trả về `HTTP/1.1 429 Too Many Requests`. |
| **OS Command Injection** | `L7-CMDI-001` | `http.request && http.request.uri contains "/api/system/network-ping"` | Query `host=127.0.0.1; id` hiện nguyên văn trong URI; khi bật L3 trả `400 Bad Request`. |
| **Path Traversal & Confidential Leak** | `L7-TRAV-001`, `L7-EXFIL-001` | `http.request && (http.request.uri contains ".." \|\| http.request.uri contains "/api/documents/5")` | Chuỗi `../../etc/passwd` hoặc tải tài liệu mật số 5; khi bật L3 trả `400/403`. |
| **Heavy CPU DoS** | `L7-DOS-001` | `http && http.request.uri contains "/api/reports/analytics"` | Tham số `iterations=500000` gây trễ phản hồi; khi bật L3 bị chặn `429` hoặc `403` (IP Ban). |

---

## 3. Bộ Lọc Tổng Hợp Khi Chạy Continuous Attack Loop (Demo Trước Hội Đồng)

```wireshark
(arp.opcode == 2) || (tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 18000) || (tcp.flags.reset == 1 && tcp.port == 18000) || (http && tcp.port == 18000)
```

> **Mẹo trình diễn:** Trên tab **`PACKETS & RULES`** của God-View, mỗi dòng gói tin trong bảng **Live Packet Inspector** đều có nút **`WS: ...`** — bấm 1 cái là copy sẵn đúng Wireshark Display Filter của gói tin đó để dán trực tiếp vào Wireshark.
