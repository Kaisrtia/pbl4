# Hướng Dẫn Học: DDoS Tầng 7, Cơ Chế Bảo Vệ Server & Giải Thích Key Log Trên God-View

> **Dự án:** PBL4 — Mô phỏng & Giám sát Tấn công Mạng & Hệ điều hành (God-View SIEM)  
> **Phạm vi:** Kiến thức trọng tâm về **DDoS tầng 7 (S3 · `L7-DOS-001`)**, **cách Target Server + God-View phòng thủ**, và **ý nghĩa toàn bộ các key trong log hiển thị trên God-View**.  
> **Đối chiếu trực tiếp từ mã nguồn:** `target-app/server/src/`, `god-view/backend/src/`, `god-view/frontend/app.js`, `shared/schemas/`.

---

## Phần 1: DDoS Tầng 7 (Application-Layer DDoS · S3)

### 1.1. Bản chất của DDoS tầng 7 là gì?

Theo mô hình OSI, **tầng 7 (Application Layer)** là tầng ứng dụng (HTTP/HTTPS, REST API, Web). Khác với DDoS tầng 3/4 (flood gói tin rác như ICMP/SYN/UDP nhằm làm nghẽn băng thông mạng):

- **Request trông như người dùng thật:** Kết nối TCP 3 bước hoàn tất bình thường, header HTTP hợp lệ, gọi đúng API công khai của web.
- **Tốn ít băng thông nhưng đốt cạn CPU/RAM:** Chỉ cần vài chục request/giây vào một API xử lý nặng (tìm kiếm phức tạp, export báo cáo, băm mật khẩu/hash...) là đủ làm nghẽn **Event Loop** của Node.js hoặc cạn kiệt database pool.
- **Khó phát hiện bằng firewall mạng thuần:** Firewall chỉ nhìn IP/port/TCP flag thì thấy lưu lượng hợp lệ, phải phân tích đến **tầng HTTP** (URL, query params, tần suất gọi API theo IP, mã phản hồi).

### 1.2. Cách dự án PBL4 mô phỏng DDoS tầng 7 (kịch bản S3)

- **Rule ID:** `L7-DOS-001`
- **Attack Tag:** `HEAVY_DOS`
- **Endpoint mục tiêu:** `GET /api/reports/analytics?iterations=80000` (hoặc `iterations=150000`)
- **Cơ chế đốt CPU thật trong server** ([reports.service.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/modules/reports/reports.service.ts)):
  1. Server thực hiện vòng lặp băm **SHA-256** liên tục theo tham số `iterations`.
  2. Mỗi `2500` vòng lặp (`SHA256_YIELD_CHUNK_SIZE`), server nhường Event Loop bằng `setImmediate()` để các API điều khiển (như `/health`, `/api/defense`, `/api/system/reset`) **không bị treo cứng**.
  3. Tuy nhiên, khi Attacker (M2) bắn dồn dập, số tác vụ nặng chạy song song (`activeJobs`) và mật độ request nặng tăng vọt → khách hàng thật truy cập ElectroShop bị xếp hàng chờ rồi nhận **`HTTP 503 Service Unavailable`**.

```mermaid
flowchart LR
    A["M2 · Attacker\n(bắn GET /api/reports/analytics?iterations=80000)"] --> B["M1 · Target Server\n(ElectroShop :18000)"]
    B --> G1{"L7IpBlockGuard\nIP có trong Blocklist?"}
    G1 -- "Có" --> R403["HTTP 403 Forbidden\n(Chặn ngay ở cửa)"]
    G1 -- "Không" --> G2{"DynamicRateLimitGuard\nKhiên L3 bật & đủ token?"}
    G2 -- "Hết token" --> R429["HTTP 429 Too Many Requests\n(Token Bucket chặn)"]
    G2 -- "Được qua" --> G3{"DataPlaneOverload\n& ReportsService"}
    G3 -- "Quá tải" --> R503["HTTP 503 Service Unavailable\n(Load Shedding)"]
    G3 -- "Chạy xong" --> R200["HTTP 200 OK\n(Hoàn tất băm SHA-256)"]
    B -. "Telemetry Log" .-> M3["M3 · God-View SIEM\n(:4000)"]
    A -. "Attacker Log (atk-*)" .-> M3
```

---

## Phần 2: Cách Server Bảo Vệ Trước DDoS Tầng 7

Một HTTP request đi vào Target Server (M1) sẽ lần lượt đi qua **5 lớp bảo vệ / xử lý** sau:

### 2.1. Lớp 1 — Chặn IP ngay tại cửa (`L7IpBlockGuard`)
- **File:** [l7-ip-block.guard.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/modules/defense/guards/l7-ip-block.guard.ts)
- **Cơ chế:** Chạy **trước** mọi controller và interceptor. Nếu `client_ip` đang nằm trong `IpBlocklistService` → chặn tức thì, không cho chạy bất kỳ tính toán nặng nào.
- **Phản hồi:** **`HTTP 403 Forbidden`** kèm header `X-L7-Blocked-By: L7_IP_BAN_AUTO` (hoặc `MANUAL`) và `X-L7-Rule-Id`.
- **Miễn trừ Control-Plane:** Không bao giờ chặn các đường dẫn `/health`, `/api/defense`, `/api/system/health`, `/api/system/reset`, `/api/system/ping` để God-View luôn điều khiển & Reset lab được.
- **Gửi log trực tiếp:** Vì Guard chạy trước Interceptor, `L7IpBlockGuard` tự gọi `sendTelemetryPayload()` để bắn log `403` về God-View.

### 2.2. Lớp 2 — Giới hạn tốc độ bằng Token Bucket (`DynamicRateLimitGuard`)
- **File:** [dynamic-rate-limit.guard.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/modules/defense/guards/dynamic-rate-limit.guard.ts)
- **Thuật toán thực tế:** **Token Bucket** (không phải Sliding Window), lưu theo khóa `(clientIp, scope)` với độ phức tạp O(1) thời gian & bộ nhớ.
- **Tách `scope` để tránh DoS làm nghẽn tính năng khác:** `reports` (`/reports/*`), `auth` (`/auth/login`), `default` (còn lại).
- **Trọng số chi phí CPU (`cost`):**
  - `iterations >= 100,000` → tốn **`3` token / request**
  - `iterations >= 50,000` → tốn **`2` token / request**
  - Thấp hơn / endpoint khác → tốn **`1` token / request**
- **Thông số mặc định** ([env.config.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/config/env.config.ts)): `capacity = 10` token (`RATE_LIMIT_MAX_REQUESTS`), `windowMs = 5000ms` (`RATE_LIMIT_WINDOW_MS`). Token được nạp lại liên tục theo thời gian thực → tránh burst 2x ở ranh giới cửa sổ của Fixed Window.
- **Giới hạn bộ nhớ chống flood IP giả:** Tối đa `2000` bucket (`MAX_TRACKED_BUCKETS`), tự dọn bucket nhàn rỗi hoặc cũ nhất.
- **Khi hết token (khi Khiên L3 bật):** Trả **`HTTP 429 Too Many Requests`**, kèm các header:
  - `X-RateLimit-Limit`: sức chứa tối đa của bucket
  - `X-RateLimit-Remaining`: số token còn lại
  - `Retry-After`: số giây nên chờ trước khi gửi lại
  - `X-L7-Rule-Id`: `L7-DOS-001`
  - `X-L7-Blocked-By`: `L3_RATE_LIMIT_ACTIVE`

### 2.3. Lớp 3 — Chống quá tải & Giữ sống Control-Plane (`DataPlaneOverloadInterceptor` + `ReportsService`)
- **File:** [data-plane-overload.interceptor.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/common/interceptors/data-plane-overload.interceptor.ts) · [reports.service.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/modules/reports/reports.service.ts)
- **Khi nào bị coi là quá tải?** Khi `activeJobs >= 2` **hoặc** có `>= 4` request nặng (`iterations >= 20,000`) trong `1800ms` gần nhất.
- **Hai cơ chế cắt tải:**
  1. **Load Shedding trong `ReportsService`:** Nếu số tác vụ nặng song song đạt `MAX_CONCURRENT_HEAVY_JOBS` (mặc định `16`) → từ chối ngay với **`HTTP 503`** (`shield: "L3_HEAVY_LOAD_SHED"`).
  2. **Bảo vệ trải nghiệm trong `DataPlaneOverloadInterceptor`:** Các API dữ liệu thường (không phải `/health`, `/api/defense`, `/api/system`, `/api/reports`) sẽ chờ ngắn trong hàng đợi (`1650ms` với trình duyệt, `250ms` với `PBL4-ClientBot`). Nếu hết giờ vẫn quá tải → trả **`HTTP 503`** (`code: "DATA_PLANE_OVERLOADED"`).
- **Phục hồi nhanh:** Khi bật Khiên L3 hoặc Ban IP, `relieveOverloadOnMitigation()` hủy các job đang chờ và đánh thức ngay các request bị kẹt.

### 2.4. Lớp 4 — Khớp luật L7 & Tự động cấm IP theo điểm rủi ro (`L7RuleMatcher` + `IpBlocklistService`)
- **File:** [l7-rule-matcher.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/common/rules/l7-rule-matcher.ts) · [ip-blocklist.service.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/modules/defense/ip-blocklist.service.ts)
- **Điều kiện kích hoạt rule `L7-DOS-001`:** Endpoint chứa `/reports/`, hoặc `statusCode === 429`, hoặc `503` với `shield === "L3_HEAVY_LOAD_SHED"`, kèm ít nhất một dấu hiệu:
  - `iterations >= 50,000` (`heavy_cpu_iterations>=50000`)
  - Có truyền tham số `iterations` (`heavy_cpu_iterations_param`)
  - Burst `>= 5` request trong `5s` (`report_burst>=5_in_5s`)
  - Bị `429` (`http_429_rate_limited`) hoặc `503` load-shed (`heavy_load_shed_503`)
- **Thuật toán chấm điểm tự động cấm IP (Weighted Exponential Decay):**
  - Trọng số `L7-DOS-001`: **`11` điểm / lần vi phạm**.
  - Điểm suy giảm theo hàm mũ với **chu kỳ bán rã (`halfLife`) = `windowMs / 2`** (mặc định `15s` cho cửa sổ `30s`).
  - Ngưỡng cấm: `violationThreshold * 10` (mặc định `3 * 10 = 30` điểm).
  - Nếu `auto_block` đang bật và đạt ngưỡng → tự động ban IP ở L3 trong **`60s`** (`L7_AUTOBLOCK_BAN_MS`), các request tiếp theo từ IP đó sẽ bị `L7IpBlockGuard` chặn bằng `403`.

### 2.5. Lớp 5 — Giám sát, Tương quan & Phản ứng tự động trên God-View (M3)
- **`DetectionRulesEngine`** ([detection-rules.ts](file:///D:/Dev/SEM4/pbl4/god-view/backend/src/detection-rules.ts)): Theo dõi burst `L7-DOS-001` kết hợp **EWMA** và **adaptive cooldown** (bắt đầu `1000ms`, backoff tối đa `5000ms`) để tránh bão cảnh báo trên UI.
- **`MultiLayerCorrelationEngine`** ([correlation-engine.ts](file:///D:/Dev/SEM4/pbl4/god-view/backend/src/correlation-engine.ts)): Gom cảnh báo theo `source_ip` trong cửa sổ trượt **`25s`**:
  - Đánh riêng S3 (`L7-DOS-001`) vẫn tạo **Incident** ngay từ hit đầu tiên (`risk_score`: `25–50/100`).
  - Tự leo thang (`ESCALATED`, `CORR-MULTI-L1`) khi tấn công `>= 2` lớp **hoặc** lặp `>= 3` hits trong `25s`.
  - Phối hợp 2 lớp: `72–90/100`; 3 lớp: `92–100/100`.
- **`TargetDefense`** ([defense.ts](file:///D:/Dev/SEM4/pbl4/god-view/backend/src/defense.ts)): Khi bật Auto-Mitigation, God-View đồng thời bật khiên và đẩy lệnh chặn IP xuống cả **L3 App** (`/api/defense/blocklist/block`) lẫn **L1 `iptables`** (`/api/blocklist/block` qua Defense Agent). Luôn bỏ qua các IP trong **whitelist** (`127.0.0.1`, `::1`, Monitor IP).

### 2.6. Bảng phân biệt nhanh mã HTTP khi Demo S3

| Mã HTTP | Ý nghĩa trong kịch bản S3 | Thành phần trả về |
|---|---|---|
| **`200 OK`** | Request lọt qua và xử lý xong (Khiên tắt hoặc còn token) | `ReportsService` |
| **`429 Too Many Requests`** | Bị giới hạn tốc độ do hết token | `DynamicRateLimitGuard` (`L3_RATE_LIMIT_ACTIVE`) |
| **`403 Forbidden`** | IP đã bị đưa vào Blocklist (auto hoặc manual) | `L7IpBlockGuard` (`L3_IP_BLOCKLIST_ACTIVE`) |
| **`503 Service Unavailable`** | Server quá tải CPU / kích hoạt cắt tải bảo vệ | `ReportsService` (`L3_HEAVY_LOAD_SHED`) hoặc `DataPlaneOverloadInterceptor` (`DATA_PLANE_OVERLOADED`) |

---

## Phần 3: Giải Thích Các Key Trong Log Trên God-View

Trên God-View có **5 loại object/log** chính. Khi bạn mở bảng log, modal JSON chi tiết, Inspector hoặc khung Incidents, mỗi key mang ý nghĩa sau:

### 3.1. Log Telemetry từ Target Server (M1 → M3)
Nguồn: [telemetry.interceptor.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/common/interceptors/telemetry.interceptor.ts), [l7-ip-block.guard.ts](file:///D:/Dev/SEM4/pbl4/target-app/server/src/modules/defense/guards/l7-ip-block.guard.ts), schema [telemetry.ts](file:///D:/Dev/SEM4/pbl4/shared/schemas/telemetry.ts).

| Key | Ví dụ | Ý nghĩa |
|---|---|---|
| `timestamp` | `"2026-12-27T12:02:31.965Z"` | Thời điểm server ghi nhận request (ISO 8601 UTC hoặc Unix ms). |
| `method` | `"GET"` | Phương thức HTTP của request. |
| `endpoint` | `"/api/reports/analytics?iterations=80000"` | Đường dẫn + query string mà client gọi vào. |
| `status_code` | `200` / `429` / `403` / `503` | Mã HTTP server trả về (xem bảng ở mục 2.6). |
| `response_time` | `73` | Thời gian server xử lý request (ms). Khi bị `L7IpBlockGuard` chặn là `1` ms. |
| `client_ip` | `"172.20.10.4"` | Địa chỉ IP nguồn gửi request. |
| `server_ip` | `"172.20.10.2"` | Địa chỉ IP của Target Server nhận request. |
| `is_suspicious` | `true` / `false` | `true` nếu khớp rule phát hiện hoặc bị chặn. |
| `attack_tag` | `"HEAVY_DOS"` | Nhãn loại tấn công (`NORMAL`, `SSH_CHAIN`, `ARP_SPOOF`, `HEAVY_DOS`). |
| `defense_action` | `"rate_limited"` | Hành động phòng thủ phía server: `allowed`, `blocked`, `rate_limited` (ngoài ra UI God-View gán `detected` cho log từ Attacker khi chưa bị chặn). |
| `rule_id` | `"L7-DOS-001"` | Mã luật bị vi phạm (chỉ có khi khớp rule hoặc bị IP Ban). |
| `payload_summary` | `{ query, body_preview, user_agent, ... }` | Tóm tắt đầu vào của request để hiển thị gọn trên UI. |
| `payload_summary.detected_patterns` | `["heavy_cpu_iterations>=50000", "http_429_rate_limited"]` | Các dấu hiệu cụ thể khiến request bị gắn cờ. |
| `payload_summary.offending_payload` | `"iterations=80000 (6 reqs @ 4.2 req/s)"` | Chuỗi tóm tắt payload vi phạm. |
| `payload_summary.attempts_count` | `6` | Số request của IP đó trong cửa sổ `5s`. |
| `payload_summary.rate_rps` | `4.2` | Tốc độ gửi ước tính (request/giây). |
| `rule_match` | `{ rule_id, rule_name, layer, category, severity, ... }` | Object đầy đủ kết quả khớp luật từ `L7RuleMatcher`. |
| `rule_match.observed_value` | `80000` | Giá trị đo được (số `iterations` hoặc số request). |
| `rule_match.threshold` | `"iterations >= 50000 or >= 5 req / 5s"` | Ngưỡng kích hoạt của rule. |
| `metadata.l7_violation_count` | `3` | Số lần vi phạm của IP trong cửa sổ `30s`. |
| `metadata.l7_auto_blocked` | `true` | `true` nếu chính request này vừa khiến IP bị tự động cấm (hoặc bị chặn bởi ban `AUTO`). |
| `metadata.l7_ip_ban` | `true` | `true` khi request bị chặn sớm bởi `L7IpBlockGuard` (`403`). |
| `metadata.l7_block_entry` | `{ ip, mode, reason, rule_id, blocked_at, expires_at, hits_blocked, ... }` | Bản ghi chi tiết trong Blocklist của server (chứa `mode: "AUTO"/"MANUAL"`, `reason`, `expires_at`, `hits_blocked`). |

### 3.2. Log Attacker (`atk-*` và `raw_attack_event`) (M2 → M3)
Nguồn: M2 gửi `AttackEvent` ([attack-event.ts](file:///D:/Dev/SEM4/pbl4/shared/schemas/attack-event.ts)), sau đó frontend God-View ([app.js](file:///D:/Dev/SEM4/pbl4/god-view/frontend/app.js#L3650-L3700)) chuẩn hóa thành dòng log có tiền tố `id: "atk-..."`.

**Các key bên ngoài (sau khi God-View chuẩn hóa):**

| Key | Ví dụ | Ý nghĩa |
|---|---|---|
| `id` | `"atk-9bd1ad58-..."` | Mã log trên UI; tiền tố `atk-` cho biết log xuất phát từ máy **Attacker (M2)**. |
| `timestamp` | `"2026-12-27T12:02:31.965Z"` | Thời điểm phát sinh sự kiện. |
| `method` | `"GET"` (S3) / `"S1"` / `"S2"` | Với S3 là `"GET"`, còn S1/S2 hiển thị luôn mã kịch bản. |
| `endpoint` | `"/api/reports/analytics?iterations=80000"` | URL tấn công S3 (hoặc nhãn `[ATTACKER S1/S2] stage (step)`). |
| `status_code` | `200` / `429` / `403` / `503` | Mã HTTP Attacker nhận được (nếu thiếu thì UI suy ra từ trạng thái chặn/bước). |
| `response_time` | `0` | UI đặt mặc định `0` cho bản ghi map từ Attacker; muốn xem độ trễ thật xem `raw_attack_event.payload.latency_ms` hoặc log Target. |
| `client_ip` | `"172.20.10.4"` | IP máy tấn công (M2). |
| `server_ip` | `"172.20.10.2"` | IP máy đích (M1). |
| `attack_tag` | `"HEAVY_DOS"` | Map từ `scenario`: `S1 → SSH_CHAIN`, `S2 → ARP_SPOOF`, `S3 → HEAVY_DOS`. |
| `is_suspicious` | `true` | Luôn là `true` đối với log từ Attacker. |
| `defense_action` | `"blocked"` / `"detected"` | UI gán `"blocked"` nếu `outcome === "BLOCKED"`, IP đang trong blocklist, hoặc khiên tương ứng đang bật; ngược lại là `"detected"`. |
| `payload_summary.run_id` | `"run-..."` | Mã định danh một lượt chạy tấn công. |
| `payload_summary.step` | `"PROGRESS"` | Bước vòng đời của lượt chạy (`START`, `PROGRESS`, `DONE`, `FAILED`...). |
| `payload_summary.outcome` | `"ALLOWED"` / `"BLOCKED"` | Kết quả phía Attacker đánh giá (lọt qua hay bị chặn). |
| `payload_summary.summary` | `"S3 PROGRESS"` | Mô tả ngắn kết quả. |
| `raw_attack_event` | `{ ... }` | Object sự kiện gốc từ M2 (giải thích ngay bên dưới). |

**Các key bên trong `raw_attack_event`:**

| Key | Ví dụ | Ý nghĩa |
|---|---|---|
| `schema_version` | `"1.0"` | Phiên bản schema của gói log Attacker. |
| `event_id` | `"9bd1ad58-..."` | ID duy nhất của sự kiện gốc (dùng để tạo `atk-<event_id>`). |
| `run_id` | `"run-..."` | Nhóm tất cả event thuộc cùng một lần bấm chạy tấn công. |
| `source_node` | `"ATTACKER"` | Định danh node gửi là M2 (Attacker). |
| `source_ip` / `target_ip` | `"172.20.10.4"` / `"172.20.10.2"` | IP nguồn tấn công và IP mục tiêu. |
| `scenario` | `"S3"` | Kịch bản (`S1`, `S2`, `S3`). |
| `event_type` | `"WORKER_EVENT"` | `"RUN_STATE"` (bắt đầu/kết thúc cả run) hoặc `"WORKER_EVENT"` (từng bước/request do worker bắn). |
| `execution_mode` | `"real"` | Luôn là `"real"` (chạy thật qua mạng LAN). |
| `payload.attempt` | `449` | Số thứ tự request trong `run_id` đó. |
| `payload.status` | `200` / `429` / `403` / `503` | Mã HTTP thực tế nhận được từ M1. |
| `payload.latency_ms` | `73` | Độ trễ (ms) từ lúc M2 gửi request đến khi nhận phản hồi. |
| `payload.outcome` | `"ALLOWED"` / `"BLOCKED"` | Request lọt qua hay bị chặn. |
| `payload.rule_id` | `"L7-DOS-001"` | Rule tương ứng trên God-View để đưa vào Detection & Correlation Engine. |

### 3.3. Log Packet Capture (`CapturedPacketEvent`)
Nguồn: [lan-v2.ts](file:///D:/Dev/SEM4/pbl4/shared/schemas/lan-v2.ts) & [detection-rules.ts](file:///D:/Dev/SEM4/pbl4/god-view/backend/src/detection-rules.ts).

| Key | Ví dụ | Ý nghĩa |
|---|---|---|
| `packet_id` | `"pkt-..."` | Mã gói tin / sự kiện HTTP suy diễn. |
| `capture_node` | `"l7-http-interceptor"` / `"target-server"` | Nơi thu thập gói tin (từ HTTP L7 hay pcap agent). |
| `iface` | `"http-l7"` / `"eth0"` | Giao diện thu thập. |
| `osi_layer` | `7` | Tầng OSI (`2`, `3`, `4`, `7`). |
| `protocol` | `"HTTP"` | Giao thức (`ARP`, `TCP`, `UDP`, `ICMP`, `HTTP`, `SSH`, `DNS`). |
| `src_ip` / `dst_ip` | `"172.20.10.4"` / `"172.20.10.2"` | IP nguồn và IP đích. |
| `src_port` / `dst_port` | `null` / `18000` | Cổng nguồn/đích (với HTTP L7, `dst_port` lấy động theo cấu hình Target App / `TARGET_PORT`, mặc định `18000`). |
| `length_bytes` / `metadata.summary_bytes` | `128` | Ước lượng kích thước (byte) của HTTP telemetry summary (không phải kích thước frame L2/TCP trên dây mạng). |
| `http_method` / `http_path` | `"GET"` / `"/api/reports/analytics?..."` | Method và path với gói HTTP. |
| `verdict` | `"DROPPED"` | **`OBSERVED`** (bình thường), **`FLAGGED`** (khớp rule nhưng chưa chặn), **`DROPPED`** (đã bị chặn). |
| `matched_rule_id` | `"L7-DOS-001"` | Rule mà gói tin khớp (hoặc `null`). |
| `blocked_by_layer` | `"L3_APP"` | Lớp phòng thủ đã chặn (`L1_NETWORK`, `L2_OS`, `L3_APP` hoặc `null`). |
| `wireshark_filter` | `http.request && ip.src == 172.20.10.4 && ...` | Gợi ý filter dán thẳng vào Wireshark để đối chiếu gói thật. |

### 3.4. Log Detection Rule Hit (`DetectionRuleHitEvent` trong Inspector)
Nguồn: [lan-v2.ts](file:///D:/Dev/SEM4/pbl4/shared/schemas/lan-v2.ts) & [detection-rules.ts](file:///D:/Dev/SEM4/pbl4/god-view/backend/src/detection-rules.ts).

| Key | Ví dụ | Ý nghĩa |
|---|---|---|
| `hit_id` | `"hit-1735...-ab12c"` | Mã cảnh báo phát hiện rule. |
| `rule_id` / `rule_name` | `"L7-DOS-001"` | ID và tên luật phát hiện. |
| `attack_category` | `"HEAVY_DOS"` | Nhóm tấn công. |
| `defense_layer` | `"L3_APP"` | Lớp phòng thủ phụ trách (`L1_NETWORK`, `L2_OS`, `L3_APP`). |
| `severity` | `"CRITICAL"` | Mức độ nghiêm trọng (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`). |
| `src_ip` / `dst_ip` | `"172.20.10.4"` / `"172.20.10.2"` | IP nguồn gây vi phạm và IP bị nhắm tới. |
| `observed_value` | `"6 req/5s (EWMA=3.2)"` | Giá trị thực tế đo được tại thời điểm vi phạm. |
| `threshold_value` | `"iterations >= 50000 or >= 5 req / 5s"` | Ngưỡng quy định của luật. |
| `mitigation_applied` | `"AUTO_BLOCKED"` | Trạng thái xử lý: **`NONE`** (chưa chặn), **`AUTO_BLOCKED`** (tự ban IP), **`MANUAL_BLOCKED`** (admin ban), **`SHIELD_BLOCKED`** (khiên đang bật nên chặn). |
| `metadata.suppressed_count` | `14` | Số hit bị gộp/nén lại trong khoảng cooldown chống spam UI. |

### 3.5. Log Incident / Correlation (`CoordinatedIncident`)
Nguồn: [correlation-engine.ts](file:///D:/Dev/SEM4/pbl4/god-view/backend/src/correlation-engine.ts).

| Key | Ví dụ | Ý nghĩa |
|---|---|---|
| `incident_id` | `"corr-1735...-x9k2"` | Mã sự cố đã được gom nhóm. |
| `source_ip` | `"172.20.10.4"` | IP tấn công chung của các cảnh báo trong cửa sổ `25s`. |
| `layers` | `["L3_APP"]` | Danh sách lớp phòng thủ bị tác động (`L1_NETWORK`, `L2_OS`, `L3_APP`). |
| `rules` | `["L7-DOS-001"]` | Danh sách rule đã khớp của `source_ip` này. |
| `hit_count` | `5` | Tổng số tín hiệu vi phạm được gom vào incident. |
| `risk_score` | `50` | Điểm rủi ro (0–100): 1 lớp `25–50`, 2 lớp `72–90`, 3 lớp `92–100`. |
| `status` | `"ESCALATED"` | **`DETECTED`** (mới phát hiện), **`ESCALATED`** (đã leo thang chặn), **`WHITELIST_PROTECTED`** (nguy hiểm nhưng IP thuộc whitelist nên không chặn). |
| `escalated_enforcement` | `"BOTH"` | Phạm vi áp lệnh chặn khi leo thang: `L1_IPTABLES`, `L3_APP_BAN`, hoặc `BOTH`. |
| `escalation_rule_id` | `"CORR-MULTI-L1"` | Mã rule tương quan đã kích hoạt leo thang. |
| `l1_shield_enabled` | `true` / `false` | Cho biết khiên L1 đã được bật kèm theo khi leo thang hay chưa. |
| `window_ms` | `25000` | Độ dài cửa sổ trượt gom cảnh báo (ms). |
| `first_seen` / `last_seen` | ISO string | Thời điểm thấy tín hiệu đầu tiên và gần nhất. |

### 3.6. Phân biệt nhanh các trường trạng thái dễ nhầm

| Trường | Nằm ở log nào | Giá trị thường gặp | Khác biệt cốt lõi |
|---|---|---|---|
| `defense_action` | Telemetry Log / UI table | `allowed`, `rate_limited`, `blocked`, `detected` | Mô tả **request đó** đã được xử lý thế nào (phía server hoặc UI suy diễn). |
| `outcome` | `raw_attack_event.payload` / `payload_summary` | `ALLOWED`, `BLOCKED` | Góc nhìn từ **Attacker (M2)** xem request của mình lọt qua hay bị chặn. |
| `verdict` | `CapturedPacketEvent` | `OBSERVED`, `FLAGGED`, `DROPPED` | Kết luận ở tầng **bắt & phân tích gói tin** (bình thường / nghi vấn / đã đánh chặn). |
| `mitigation_applied` | `DetectionRuleHitEvent` | `NONE`, `SHIELD_BLOCKED`, `AUTO_BLOCKED`, `MANUAL_BLOCKED` | **Biện pháp giảm thiểu** nào đã áp dụng cho cảnh báo rule đó. |
| `status` | `CoordinatedIncident` | `DETECTED`, `ESCALATED`, `WHITELIST_PROTECTED` | Trạng thái vòng đời của **sự cố gom nhóm**. |

### 3.7. JSON rút gọn hiển thị trên Inspector God-View (`formatInspectorDetails`)
Từ bản cập nhật UI mới nhất ([app.js](file:///D:/Dev/SEM4/pbl4/god-view/frontend/app.js#L2785-L2853)), khi bạn bấm vào một dòng log/gói tin để mở **Inspector**, God-View không in toàn bộ object thô nữa mà **rút gọn thành các key cốt lõi** theo 3 nhóm:

1. **Packet Capture (`CapturedPacketEvent`):**
   - `time`, `protocol`, `layer` (vd: `"L7"`), `src` (`ip:port`), `dst` (`ip:port`), `request` (`GET /api/...`), `verdict`, `blocked_by`, `rule_id`, `payload`.
2. **Tấn công phi-HTTP (S1 `SSH`, S2 `ARP`):**
   - `time`, `protocol`, `src_ip`, `target`, `stage`, `tag`, `defense`, `detail`.
3. **HTTP Telemetry / S3 App DDoS:**
   - `time`, `src_ip`, `dst_ip`, `method`, `endpoint`, `status`, `latency_ms`, `tag`, `defense`, `rule_id`, `reason`, kèm theo `query`, `params`, `body`, `detail` (hoặc `payload`).

---

## Lệnh kiểm tra nhanh khi học / demo

```powershell
# Bắn thử kịch bản L7 App DDoS (S3)
node scripts/attack-l7.mjs --dos

# Kiểm tra / bật / tắt Khiên L3 trên Target Server
node scripts/attack-l7.mjs --status
node scripts/attack-l7.mjs --enable
node scripts/attack-l7.mjs --disable

# Build lại backend God-View nếu có chỉnh sửa code
npm --prefix god-view/backend run build
```
