# Bản Kiểm Chứng Phòng Thủ L3 Độc Lập (Defense-in-Depth) & Reset Đồng Bộ LAN (Task F4-T3)

> **Phụ trách:** Hoàng Trung (TV3 — Target App & Tấn công/Phòng thủ Tầng Ứng dụng L7)  
> **Môi trường kiểm chứng:** Native Linux trên Máy 1 (`0.0.0.0:18000`, ElectroShop NestJS + SQLite WAL) đồng bộ qua mạng LAN thật với Máy 3 (God-View SIEM Hub).

---

## 1. Dịch Vụ Đích Thật & Giả Định Lỗ Hổng (Misconfiguration) Trên Máy 1

Để đảm bảo mọi đòn tấn công đều tác động lên **ứng dụng và cơ sở dữ liệu thật** (không giả lập dữ liệu cứng), Máy 1 chạy trực tiếp ứng dụng thương mại điện tử **ElectroShop** kèm **SQLite WAL**:

| Thành phần đích | Endpoint / Dịch vụ thật | Giả định lỗ hổng (Khi Khiên L3 TẮT) | Luật phát hiện L7 |
| :--- | :--- | :--- | :--- |
| **Xác thực SQLite** | `POST /api/auth/login` | Nối chuỗi SQL thô (`raw SQL`) chưa dùng Prepared Statements | `L7-SQLI-001` |
| **Chẩn đoán mạng OS** | `GET /api/system/network-ping?host=` | Nối tham số trực tiếp vào `exec("ping -c 1 " + host)` chưa lọc ký tự shell | `L7-CMDI-001` |
| **Tải tệp kỹ thuật** | `GET /api/files/download?name=` | Không chuẩn hóa biên thư mục `/data/public`, cho phép `../` | `L7-TRAV-001` |
| **Kho tài liệu R&D** | `GET /api/documents/5/download` | Thiếu kiểm tra chính sách phân quyền cho bản ghi `is_confidential = 1` | `L7-EXFIL-001` |
| **Báo cáo phân tích** | `GET /api/reports/analytics?iterations=` | Không giới hạn tần suất gọi API nặng CPU (băm SHA-256 lặp) | `L7-DOS-001` |
| **Đăng nhập chậm** | `POST /api/auth/login` (~1 req/s) | Tần suất thấp lách qua ngưỡng bão gói tin của tường lửa mạng L1 | `L7-BRUTE-001` |

---

## 2. Kết Quả Kiểm Chứng L3 Defense-in-Depth Độc Lập (L1/L2 Đang TẮT)

Chạy kiểm chứng tự động qua địa chỉ mạng LAN thật (`node scripts/verify-l3-defense-lan.mjs --target http://<IP_MAY_1>:18000 --godview http://<IP_MAY_3>:14000`) với **L1 Network = OFF** và **L2 OS = OFF** (mô phỏng tình huống tấn công đã lọt qua lớp bảo vệ bên ngoài):

| Giai đoạn kiểm chứng | Kịch bản kiểm thử | Khiên L3 TẮT (Baseline) | Khiên L3 BẬT (L1/L2 TẮT) | Kết quả |
| :--- | :--- | :--- | :--- | :---: |
| **P0 — Readiness** | Storefront `/`, `/api/system/health`, SQLite 6 SP, 6 L7 Rules | Online trên `0.0.0.0`, đầy đủ metadata LAN | Online ổn định | **PASS** |
| **P1 / P2 — SQLi** | `POST /api/auth/login` (`admin' --`) | `200 OK` (Bypass Admin JWT, `X-L7-Rule-Id: L7-SQLI-001`) | `401 Unauthorized` (Prepared Statements) | **PASS** |
| **P1 / P2 — CMDi** | `GET /api/system/network-ping?host=127.0.0.1; id` | `200 OK` (Chạy thật `uid=...`, `L7-CMDI-001`) | `400 Bad Request` (`L3_COMMAND_INJECTION_BLOCKED`) | **PASS** |
| **P1 / P2 — Traversal** | `GET /api/files/download?name=../../package.json` | `200 OK` (Đọc thật `package.json`, `L7-TRAV-001`) | `400 Bad Request` (`L3_INPUT_SANITIZATION_ACTIVE`) | **PASS** |
| **P1 / P2 — Exfil** | `GET /api/documents/5/download` | `200 OK` (Rò rỉ `FLAG{...}`, `L7-EXFIL-001`) | `403 Forbidden` (`L3_CONFIDENTIAL_POLICY_ACTIVE`) | **PASS** |
| **P2 — Heavy DoS** | 12 request `iterations=60000` liên tiếp | 12/12 ép CPU xử lý | Bóp nghẹt bằng `429 Too Many Requests` (`L3_RATE_LIMIT_ACTIVE`) | **PASS** |
| **P2 — Traffic hợp lệ** | Client hợp lệ `GET /api/products` | `200 OK` | `200 OK` (Không chặn nhầm người dùng thật) | **PASS** |
| **P3 — L7 Auto-Block** | Chỉ bật `auto_block: true` (L1/L2 & cờ L3 khác TẮT) | IP Attacker gửi 3 đòn vi phạm | Tự động ban IP Attacker (`403 AUTO`), Client hợp lệ vẫn `200 OK` | **PASS** |
| **P4 — Reset 1-Chạm** | Đồng bộ `POST /api/lab/reset` từ Máy 3 → Máy 1 | Blocklist có IP bị chặn, DB đã biến đổi | Reset hoàn tất `< 3s` (~62–76ms), Blocklist `0`, Cart `2` | **PASS** |

- **Tổng kết chạy thực tế:** `16/16 PASSED` qua IP LAN thật (`0.0.0.0`).

---

## 3. Lệnh Vận Hành & Kiểm Chứng Nhanh Trên Mạng LAN 3 Máy

```bash
# 1. Khởi chạy Target Server trực tiếp trên Máy 1 (không dùng Docker 1 máy)
./scripts/start-target-lan.sh --godview-ip <IP_LAN_MAY_3> --port 18000

# 2. Chạy kiểm chứng L3 Defense-in-Depth độc lập & đồng bộ Reset từ Máy 2 hoặc Máy 1
node scripts/verify-l3-defense-lan.mjs \
  --target http://<IP_LAN_MAY_1>:18000 \
  --godview http://<IP_LAN_MAY_3>:14000

# 3. Chạy vòng lặp tấn công L7 liên tục xen kẽ traffic hợp lệ (Máy 2 - Attacker)
node scripts/attack-l7.mjs --continuous --target http://<IP_LAN_MAY_1>:18000 --speed normal

# 4. Reset 1-Chạm đồng bộ Máy 3 <-> Máy 1 kèm xác minh trạng thái sạch (< 3s)
node scripts/reset-target.mjs \
  --target http://<IP_LAN_MAY_1>:18000 \
  --godview http://<IP_LAN_MAY_3>:14000 \
  --verify
```
