# Quy Hoạch Mạng LAN 3 Máy Thật & JSON Schema v2 (`F1-ALL` / `F1-T1`)

> **Phạm vi:** Tài liệu giao ước chung Giai đoạn 1 (`M1`) giữa TV1 (Hạnh Nguyên — Monitor/SIEM), TV2 (Minh Trí — Mạng & OS/Attacker) và TV3 (Hoàng Trung — Target App ElectroShop & L7).  
> **Nguyên tắc:** Không chạy gộp toàn bộ 4 container trên 1 máy Docker khi bảo vệ. Triển khai trực tiếp trên **3 máy vật lý cùng mạng LAN / Wi-Fi Hotspot**.

---

## 1. Quy Hoạch 3 Máy Vật Lý & Cổng Dịch Vụ Chuẩn

| Máy vật lý | Vai trò | Phụ trách | Dịch vụ chạy trực tiếp | Cổng chuẩn (`Fix-Plan`) | Ghi chú kết nối |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Máy 1** | **Target Server** | TV3 (App) + TV2 (Agent/OS) | - ElectroShop NestJS + SQLite WAL<br>- `integration/host_agent.py`<br>- `target-app/defense/` + Defense Agent (L1/L2/`iptables`)<br>- Packet Sniffer Agent (GĐ2) | - Target App: **`0.0.0.0:18000`**<br>- SSH Lab: **`22`**<br>- Defense Control Agent (TV2): **`0.0.0.0:18080`** *(tùy chọn, đổi động được)* | Đẩy Telemetry HTTP L7 (`POST /api/telemetry`) và Kernel Telemetry (`POST /api/telemetry/host`) sang IP Máy 3 (`:4000`). |
| **Máy 2** | **Attacker** | TV2 (S1–S6) + TV3 (L7 Runner) | - Attacker Controller + Web UI<br>- Python/Scapy workers (`S1`–`S6`)<br>- `scripts/attack-l7.mjs` (Continuous L7) | - Attacker Web UI & API: **`0.0.0.0:19090`**<br>- Data Exfiltration Receiver (`S4`): **`9001`** | Gửi lưu lượng tấn công thật sang IP Máy 1 và gửi sự kiện chuẩn hóa (`POST /api/events/attack`) sang IP Máy 3 (`:4000`). |
| **Máy 3** *(đặt giữa hội đồng)* | **Monitor / God-View SIEM** | TV1 (Hạnh Nguyên — Windows) | - `god-view/backend` (Express + Socket.IO)<br>- `god-view/frontend` (Protocol SIEM UI) | - God-View Hub & UI: **`0.0.0.0:4000`** | Tự nhận diện IP LAN/Wi-Fi thật trên Windows. **IP Máy 3 luôn nằm trong `whitelist_ips`** để Auto-Mitigation / Blocklist không chặn mất kênh giám sát. |

> **Lưu ý về IP LAN động:** Khi chuyển giữa Wi-Fi phòng lab, Hotspot điện thoại hoặc LAN phòng hội đồng, dải IP có thể thay đổi (ví dụ `192.168.1.x`, `192.168.137.x`, `172.20.10.x`). God-View hỗ trợ cấu hình **qua file `.env`** VÀ **cập nhật trực tiếp trên giao diện UI** (`LAN CONFIG` Drawer → lưu cục bộ vào `god-view/backend/.data/lan-config.json`, đã gitignore) mà **không cần sửa code hay restart server**.

---

## 2. API Cấu Hình Động & Kiểm Tra Sức Khỏe 3 Máy (`F1-T1`)

| Method & Endpoint | Mô tả |
| :--- | :--- |
| `GET /api/lan/config` | Trả về cấu hình 3 máy hiện tại (`LanTopologyConfig`) và danh sách IP LAN tự phát hiện của Máy 3. |
| `PUT /api/lan/config` | Cập nhật động IP/URL của Máy 1 (`target_ip`, `target_app_url`, `target_agent_url`), Máy 2 (`attacker_ip`, `attacker_url`), `client_ip`, `whitelist_ips`, áp dụng ngay lập tức cho `TargetDefense`, `LanHeartbeatService`, `networkState`, `osL7State` và broadcast Socket.IO `LAN_CONFIG_UPDATE`. |
| `GET /api/lan/status` | Trả về `LanHeartbeatSnapshot` — trạng thái `ONLINE / DEGRADED / OFFLINE`, `rtt_ms`, `last_seen_at` của từng máy và từng dịch vụ con (`Target App`, `Host Agent`, `Attacker API`, `God-View Hub`). |
| `POST /api/lan/probe` | Chủ động thực hiện kiểm tra kết nối (active HTTP probe) ngay lập tức tới Máy 1 & Máy 2 và broadcast `LAN_HEARTBEAT_UPDATE`. |

### Sự kiện Socket.IO bổ sung ở Giai đoạn 1
- `LAN_CONFIG_UPDATE`: Phát khi cấu hình IP/endpoint 3 máy thay đổi.
- `LAN_HEARTBEAT_UPDATE`: Phát định kỳ (mặc định 4s/lần) hoặc ngay sau `POST /api/lan/probe`.
- `INITIAL_STATE`: Mở rộng thêm `lan_config` và `lan_heartbeat` (giữ nguyên toàn bộ trường v1 để tương thích ngược).

---

## 3. Hợp Đồng JSON Schema v2 (`shared/schemas/lan-v2.ts` & `lan-v2.schema.json`)

Schema v2 mở rộng song song v1, phục vụ liên thông GĐ1 → GĐ4:
1. **`CapturedPacketEvent`** (`schema_version: "2.0"`): Bắt gói tin thật (`ARP`, `TCP`, `HTTP`, `SSH`), tách rõ trạng thái `verdict: "OBSERVED" | "FLAGGED" | "DROPPED"` (phân biệt *Intercept/Log* vs. *Block/Drop*) và kèm `wireshark_filter`.
2. **`DetectionRuleDefinition` & `DetectionRuleHitEvent`**: Gắn rõ `rule_id`, `defense_layer` (`L1_NETWORK | L2_OS | L3_APP`), `osi_layer` (`2 | 3 | 4 | 7 | "OS"`), `observed_value`, `threshold_value` và `mitigation_applied`.
3. **`IpBlockEntry`, `IpBlockCommand` & `AutoMitigationState`**: Phân biệt rõ nguồn chặn `AUTO_RULE` vs. `MANUAL_ADMIN`, lớp thực thi `L1_IPTABLES | L3_APP_BAN | BOTH`, và bảo vệ `whitelist_ips`.
4. **`LanTopologyConfig` & `LanHeartbeatSnapshot`**: Trạng thái kết nối thực tế 3 máy LAN.

---

## 4. API Bắt Gói Tin Thật & Tập Luật Phát Hiện (`F2-T1` / `F2-T2` / `F2-T3`)

| Method & Endpoint | Mô tả |
| :--- | :--- |
| `POST /api/telemetry/packets` | Điểm tiếp nhận gói tin thật (đơn lẻ hoặc batch `{ packets: [...] }`) từ **Live Packet Sniffer Agent** (`Scapy`/`tcpdump`/`libpcap` của TV2 trên Máy 1). Tự đánh dấu `target_packet_sniffer` là `ONLINE`, chạy `DetectionRulesEngine` (Đọc → Phân tích → Đánh chặn) và phát `PACKET_CAPTURE_UPDATE` + `RULE_HIT_UPDATE`. |
| `GET /api/telemetry/packets` | Lấy danh sách gói tin bắt được gần nhất (hỗ trợ lọc `?protocol=ARP\|TCP\|HTTP\|SSH`, `?verdict=OBSERVED\|FLAGGED\|DROPPED`, `?osi_layer=2\|4\|7`, `?limit=`). |
| `GET /api/rules` | Trả về danh mục đầy đủ **12 Detection Rules** (4 luật `L1_NETWORK`, 2 luật `L2_OS`, 6 luật `L3_APP` đồng bộ 100% Rule ID với `F2-T3`), thống kê và danh sách Rule Hits gần nhất. |
| `PATCH /api/rules/:ruleId` | Bật/tắt (`enabled`) hoặc điều chỉnh ngưỡng (`threshold_value`, `threshold_label`) của từng luật lúc runtime và broadcast `RULES_CATALOG_UPDATE`. |
| `GET /api/rules/hits` | Trả về lịch sử cảnh báo vi phạm tập luật (hỗ trợ `?layer=L1_NETWORK\|L2_OS\|L3_APP`, `?rule_id=`, `?limit=`). |

---

## 5. API Auto-Mitigation, Active IP Blocklist & Reset 3 Máy (`F3-T1` / `F4-T1`)

| Method & Endpoint trên God-View (Máy 3) | Mô tả |
| :--- | :--- |
| `GET /api/defense/auto-mitigation` | Lấy trạng thái công tắc `AUTO-MITIGATION` (`enabled`, `auto_block_ip`, `auto_enable_shield`, `whitelist_ips`, `active_blocklist`). |
| `POST /api/defense/auto-mitigation` | Bật/tắt chế độ Tự động chặn khi vượt ngưỡng Rule và đồng bộ cờ `auto_block` sang Máy 1 Target App. |
| `GET /api/defense/blocklist` | Lấy bảng `ACTIVE IP BLOCKLIST` (phân biệt nguồn `AUTO_RULE` vs. `MANUAL_ADMIN`). |
| `POST /api/defense/blocklist/block` | Chặn IP thủ công (`MANUAL_ADMIN`) — tự kiểm tra chống chặn nhầm `whitelist_ips` và đẩy đồng bộ xuống **L3 Target App (`POST /api/defense/blocklist/block`)** + **L1 Defense Agent (`POST /api/blocklist/block`)**. |
| `POST /api/defense/blocklist/unblock` | Gỡ chặn IP thủ công đồng bộ cả L1 & L3. |
| `DELETE /api/defense/blocklist` | Xóa sạch toàn bộ IP đang bị chặn. |
| `POST /api/lab/reset` | **Reset Lab 1-Chạm 3 Máy (`< 3s SLA`):** Xóa sạch Blocklist, Rule Alerts, Live Packet Inspector, Ring Buffer, Kill Chain và gửi song song lệnh reset tới Máy 1 Target App (`/api/system/reset`), Máy 1 Defense Agent (`/api/reset`), Máy 2 Attacker (`/api/runs/stop-all`). |
