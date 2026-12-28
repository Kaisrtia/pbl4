# Hiểu ARP Spoofing S2 và Khiên Network L1 trong PBL4

> **Đối chiếu mã nguồn:** ngày 28/12/2026, nhánh `develop-2`, commit `4bc7502` (working tree sạch). Xem thêm bản tóm tắt nhanh tại [arp-hai-chieu.md](arp-hai-chieu.md).

Tài liệu này dành cho thành viên phụ trách **Máy 2 (Attacker)** và toàn nhóm khi cần hiểu sâu nguyên lý mạng, luồng thực thi thực tế trong mã nguồn, giới hạn bằng chứng và liên hệ kiến thức an toàn mạng thực tế để trình bày khi demo hoặc bảo vệ đồ án.

Các địa chỉ IP trong bài là cấu hình demo 3 máy LAN của nhóm; tài liệu được đối chiếu trực tiếp từ mã nguồn và bộ kiểm thử của repository, không thay thế việc kiểm tra trực tiếp bảng ARP trên 3 máy thật trong buổi demo.

---

## 1. Ý tưởng cốt lõi

Trong cùng một mạng LAN Ethernet/Wi-Fi, **Máy 1 (Server)** và **Máy 3 (Client)** giao tiếp với nhau bằng địa chỉ IPv4 ở tầng 3 (Network), nhưng để gửi frame ra dây mạng/sóng Wi-Fi ở tầng 2 (Data Link), mỗi máy đều phải biết **địa chỉ MAC** tương ứng của đối phương.

Kịch bản **S2 (ARP Spoofing — L2 MitM)** trong bản code hiện tại thực hiện **đầu độc ARP hai chiều (`BIDIRECTIONAL`)**:
1. Gửi ARP Reply giả tới **Máy 1**, khai báo `IP_M3` thuộc về `MAC_M2`.
2. Gửi ARP Reply giả tới **Máy 3**, khai báo `IP_M1` thuộc về `MAC_M2`.
3. Bật **IPv4 forwarding** và mở đúng 2 rule `iptables FORWARD` trên **Máy 2** để gói tin từ M3 → M2 → M1 (HTTP Request) và từ M1 → M2 → M3 (HTTP Response) vẫn đi thông suốt, đồng thời **PacketObserver** trên Máy 2 nghe lén và hiển thị các gói HTTP plaintext trong tab **Loot**.

**Khiên Network L1** trên Máy 1 ([lan_defense.py](../../integration/lan_defense.py)) bảo vệ ánh xạ đó bằng cách ghim tĩnh (`PERMANENT` Static ARP) `IP_M3 → MAC_M3` trong neighbor table của Linux trên Máy 1, kết hợp luật lọc SYN `iptables`. **God-View** trên Máy 3 đóng vai trò trung tâm điều khiển, phát hiện (IDS/SIEM) và hiển thị.

> **Nguyên tắc vàng khi bảo vệ đồ án:** Luôn tách bạch 3 lớp bằng chứng độc lập:
> 1. *Gói ARP giả đã được phát đi* (worker log / sniffer thấy frame).
> 2. *Bảng ARP của nạn nhân thực sự bị đổi* (`ip neigh` trên Linux M1, `arp -a` trên Windows M3).
> 3. *Lưu lượng thực sự đi xuyên qua Máy 2 và tới đích* (Tab Loot trên M2 đối chiếu với giao dịch thực tế trên trình duyệt M3).

---

## 2. Ba máy trong bài demo và bảng đối chiếu biến

| Ký hiệu | Vai trò | IPv4 (mẫu demo LAN) | MAC |
| --- | --- | --- | --- |
| **M1** | Target Server (Linux), chạy ElectroShop, Host Agent, Sniffer và Defense Agent (`:18080`) | `172.20.10.2` | `30:f6:ef:db:c4:78` |
| **M2** | Attacker Controller (`:9000`) và worker S2 (Linux, interface ví dụ `wlo1`) | `172.20.10.4` | `MAC_M2` (đọc từ interface thật) |
| **M3** | Monitor + Client (Windows), chạy God-View (`:4000`) và trình duyệt truy cập ElectroShop | `172.20.10.3` | `MAC_M3` (baseline thật của M3) |

M3 giữ hai vai trò cùng lúc: vừa là trạm **God-View** nhận telemetry và ra lệnh phòng thủ, vừa là **Client** mở trình duyệt thao tác với ElectroShop. Do đó trong cấu hình S2 trên LAN 3 máy, `S2_CLIENT_IP` (fallback qua `GODVIEW_IP` trong [config.ts](../../attacker/src/config.ts)) trỏ trực tiếp tới M3.

**Cẩn thận nhầm tên biến `peer` khi đọc code:**

| Tên biến trong code | File | Ý nghĩa thực tế |
| --- | --- | --- |
| `target` | `attacker/scripts/arp_spoof.py` | **M1** (Target Server) |
| `peer` | `attacker/scripts/arp_spoof.py` | **M3** (Client bị giả mạo IP) |
| `local` | `attacker/scripts/arp_spoof.py` | **M2** (Attacker) |
| `scope.target` | `integration/lan_defense.py`, `lan_scope.py` | **M1** (Target Server) |
| `scope.peer` | `integration/lan_defense.py`, `lan_scope.py` | **M2** (Attacker bị giới hạn/chặn) |
| `scope.monitor` | `integration/lan_defense.py`, `lan_scope.py` | **M3** (God-View / Client hợp lệ) |

---

## 3. Kiến thức nền thực tế: IP, MAC, ARP và vì sao ARP dễ bị tấn công

### 3.1. Đóng gói Layer 2 vs Layer 3 (Encapsulation)

Trong bộ giao thức TCP/IP:
- **Địa chỉ IP (OSI Layer 3)** là địa chỉ *end-to-end* (điểm đầu – điểm cuối): trong toàn bộ hành trình từ M3 qua M2 sang M1, IP nguồn vẫn là `IP_M3` và IP đích vẫn là `IP_M1`.
- **Địa chỉ MAC (OSI Layer 2)** là địa chỉ *hop-by-hop* (từng chặng trên liên kết cục bộ): khi M3 gửi frame cho M2 chuyển tiếp, Ethernet destination MAC là `MAC_M2`; khi M2 chuyển tiếp tới M1, Ethernet source đổi thành `MAC_M2` và destination thành `MAC_M1`.

### 3.2. Bản chất không xác thực của ARP ([RFC 826](https://www.rfc-editor.org/rfc/rfc826))

**ARP (Address Resolution Protocol)** ra đời từ năm 1982 với giả định mạng nội bộ là môi trường tin cậy. ARP có hai lỗ hổng thiết kế kinh điển:
1. **Không có xác thực (No Authentication):** Bất kỳ host nào trong cùng broadcast domain cũng có thể phát ra gói ARP Reply tuyên bố mình sở hữu một IP bất kỳ; không có chữ ký số hay mật mã để kiểm chứng.
2. **Phi trạng thái / Tin cậy mù quáng (Stateless / Unsolicited Updates):** Về lý thuyết, một host chỉ nên nhận ARP Reply khi trước đó nó đã gửi ARP Request (`op=1`). Tuy nhiên, để hỗ trợ tính năng **Gratuitous ARP** (RFC 5227 — dùng khi đổi card mạng, failover HA cluster như VRRP/Keepalived, hoặc phát hiện trùng IP), nhiều hệ điều hành cho phép cập nhật cache ngay cả khi nhận ARP Reply không có yêu cầu trước đó (*unsolicited ARP Reply*), đặc biệt nếu đã có sẵn entry động trong bảng neighbor.

### 3.3. Máy trạng thái Neighbor Cache trong Linux và Windows

Trong thực tế, Linux không chỉ lưu cặp `IP → MAC` đơn giản mà vận hành **Neighbor Unreachability Detection (NUD)** theo mô hình [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861) áp dụng cho cả IPv4 ([ip-neighbour(8)](https://man7.org/linux/man-pages/man8/ip-neighbour.8.html)):
- `REACHABLE`: ánh xạ vừa được xác nhận gần đây, đang tin dùng.
- `STALE`: hết thời gian xác nhận (`base_reachable_time_ms`), vẫn dùng được nhưng sẽ chuyển sang `DELAY` → `PROBE` khi có gói gửi đi.
- `DELAY` / `PROBE`: đang chờ xác nhận tầng trên hoặc gửi unicast ARP Request thăm dò lại.
- `PERMANENT`: ánh xạ do quản trị viên ghim tĩnh; kernel **không** hết hạn và **không** ghi đè bằng ARP động thông thường.

Windows (từ Vista trở lên) cũng áp dụng máy trạng thái tương tự (`Reachable`, `Stale`, `Probe`, `Permanent`), có thể xem bằng `arp -a` hoặc chi tiết hơn bằng `netsh interface ipv4 show neighbors`.

### 3.4. Phân biệt các khái niệm dễ nhầm khi trả lời hội đồng

- **Lớp phòng thủ `L1_NETWORK` ≠ Tầng 1 OSI:** Trong PBL4, `L1 / L2 / L3` là 3 lớp *Defense-in-Depth* (L1 Mạng, L2 Hệ điều hành, L3 Ứng dụng). Còn giao thức ARP hoạt động ở **tầng 2 OSI (Data Link)** (hoặc tầng 2.5 nằm giữa L2 và L3).
- **ARP không có cổng TCP/UDP:** Con số cổng xuất hiện trong cột Target của bảng History (ví dụ `:18000` khi cấu hình `SERVER_PORT=18000`, hoặc mặc định `:8000` trong `attacker/src/config.ts`) chỉ là nhãn chung UI dựng cho mọi kịch bản khác `S1` (`run.scenario === 'S1' ? ssh_port : http_port`), không phải cổng của ARP.
- **Bảng ARP của Host ≠ Bảng CAM (MAC Address Table) của Switch:**
  - Host lưu bảng **ARP**: `IP → MAC`. Tấn công vào đây là **ARP Spoofing**.
  - Switch L2 lưu bảng **CAM**: `MAC → Switch Port`. Tấn công làm tràn bảng này là **MAC Flooding** (như `macof`), khác hoàn toàn với S2.

---

## 4. Chính xác S2 hai chiều sửa những ánh xạ nào?

Trong [arp_spoof.py](../../attacker/scripts/arp_spoof.py), `run()` tạo **hai cặp** frame `forged` (đầu độc) và `restored` (khôi phục) cho hai phía `target` (M1) và `client` (M3):

| Thuộc tính frame | Gói giả gửi tới **M1 (Target Server)** | Gói giả gửi tới **M3 (Windows Client)** |
| --- | --- | --- |
| **Ethernet `src`** | `MAC_M2` | `MAC_M2` |
| **Ethernet `dst`** | `MAC_M1` (unicast) | `MAC_M3` (unicast) |
| **ARP `op`** | `2` (ARP Reply) | `2` (ARP Reply) |
| **ARP `psrc`** (IP bị mạo danh) | `IP_M3` (`172.20.10.3`) | `IP_M1` (`172.20.10.2`) |
| **ARP `hwsrc`** (MAC giả mạo) | `MAC_M2` | `MAC_M2` |
| **ARP `pdst`** (IP nạn nhân) | `IP_M1` (`172.20.10.2`) | `IP_M3` (`172.20.10.3`) |
| **ARP `hwdst`** (MAC nạn nhân) | `MAC_M1` | `MAC_M3` |

**Thay đổi trong bảng neighbor ở cả hai đầu:**

```text
Trên M1 (Linux Server):
  Trước S2              172.20.10.3  →  MAC_M3  (REACHABLE / STALE)
  Trong S2 (L1 TẮT)     172.20.10.3  →  MAC_M2  (bị đầu độc)
  Trong S2 (L1 BẬT)     172.20.10.3  →  MAC_M3  (PERMANENT — được giữ nguyên)

Trên M3 (Windows Client):
  Trước S2              172.20.10.2  →  MAC_M1  (dynamic)
  Trong S2 (L1 TẮT)     172.20.10.2  →  MAC_M2  (bị đầu độc)
  Trong S2 (L1 BẬT)     172.20.10.2  →  MAC_M2  (vẫn có thể bị đổi vì Windows chưa ghim Static ARP!)
```

> **Lưu ý quan trọng về địa chỉ nguồn (`psrc`):** Trong gói ARP giả bắn tới M1, `psrc` là `IP_M3` (`172.20.10.3`), còn `hwsrc` và `Ether.src` mới là `MAC_M2`. Do đó, nếu nhìn sơ qua IP nguồn của gói ARP mà vội kết luận "M3 đang tấn công M1" là **sai hoàn toàn** — đây là lý do God-View phải đối chiếu MAC với baseline và cấm Auto-Block IP nguồn khi phát hiện `arp_mac_mismatch` (xem mục 15).

---

## 5. Luồng gói tin MITM hai chiều, Asymmetric MITM và góc nhìn HTTPS thực tế

### 5.1. Khi Khiên L1 TẮT: Full Two-Way MITM (Đối xứng hai chiều)

Khi cả M1 và M3 đều chấp nhận ánh xạ giả và `Forwarding` trên M2 hoạt động, toàn bộ giao dịch HTTP đi qua M2 ở cả hai chiều:

```mermaid
sequenceDiagram
    participant C as M3 Client (Browser)
    participant A as M2 Attacker (Forwarding + Observer)
    participant T as M1 Target (ElectroShop)
    Note over C,T: Cả hai bảng ARP đều trỏ đối phương về MAC_M2
    C->>A: HTTP Request (IP: M3 → M1 | MAC: M3 → M2)
    Note right of A: Observer bắt được Request (POST login, cookie, query...)
    A->>T: Chuyển tiếp Request (IP: M3 → M1 | MAC: M2 → M1)
    T->>A: HTTP Response (IP: M1 → M3 | MAC: M1 → M2)
    Note right of A: Observer bắt được Response (200 OK, JSON sản phẩm/token...)
    A->>C: Chuyển tiếp Response (IP: M1 → M3 | MAC: M2 → M3)
```

Nhờ cơ chế hai chiều này, khi M3 đăng nhập hoặc thao tác API trên ElectroShop qua HTTP, tab **Loot** trên M2 có thể bắt được **cả chiều Request (`client->target`, ví dụ `POST /api/auth/login` chứa JSON credentials) lẫn chiều Response (`target->client`, ví dụ `HTTP/1.1 200 OK`)**.

### 5.2. Khi Khiên L1 BẬT trên M1: Hiện tượng Asymmetric MITM (Bất đối xứng)

Đây là điểm cực kỳ quan trọng về mặt kỹ thuật thực tế cần trình bày thẳng thắn khi bảo vệ:
- `integration/lan_defense.py` hiện chỉ chạy trên **Linux M1** và ghim Static ARP cho `IP_M3 → MAC_M3`.
- Hệ thống **không** cài Defense Agent hay ghim Static ARP trên **Windows M3**.

Vì vậy, khi bật L1 trên M1 trong lúc S2 hai chiều chạy:
- **Chiều M1 → M3 (HTTP Response):** M1 giữ đúng `MAC_M3` (`PERMANENT`) nên gói trả lời đi **thẳng** từ M1 → M3, **không** qua M2.
- **Chiều M3 → M1 (HTTP Request):** Windows M3 vẫn có thể chấp nhận ARP Reply giả và gửi gói Request qua M2 (`M3 → M2 → M1`)!

```mermaid
sequenceDiagram
    participant C as M3 Client (Chưa có Static ARP)
    participant A as M2 Attacker
    participant T as M1 Target (L1 ON - Static ARP)
    C->>A: HTTP Request (M3 bị đầu độc → đi qua M2)
    A->>T: M2 chuyển tiếp Request tới M1
    T->>C: HTTP Response (M1 giữ MAC_M3 → đi thẳng về M3, bỏ qua M2)
```

**Bài học thực tế từ hiện tượng Asymmetric MITM:**
1. Trong mạng doanh nghiệp thực tế, bảo vệ ARP **chỉ ở một đầu cuối** (chỉ Server) không đủ để ngăn chặn hoàn toàn MITM hai chiều — kẻ tấn công vẫn có thể nghe lén lưu lượng chiều đi từ Client lên Server (vốn lại là chiều hay chứa mật khẩu/API key!). Muốn chống triệt để ở tầng 2 phải bảo vệ **cả hai đầu** hoặc chặn ngay tại **Switch** bằng **Dynamic ARP Inspection (DAI)**.
2. Trong TCP/IP thực tế, Asymmetric Routing vẫn giữ kết nối TCP sống bình thường nếu không có stateful firewall chặn ở giữa (vì M2 chỉ dùng rule `FORWARD` stateless theo IP+MAC, không dùng `conntrack` bắt buộc thấy cả 2 chiều).

### 5.3. Liên hệ thực tế: Vì sao HTTP bị đọc trộm, còn HTTPS/TLS thì không?

ElectroShop trong bài lab chạy **HTTP thuần (plaintext)** để minh họa trực quan hậu quả của L2 MitM (đọc rõ JSON đăng nhập, danh sách sản phẩm, header). Ngoài thực tế sản xuất:
- **TLS 1.3 ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446))** mã hóa toàn bộ tầng ứng dụng (HTTP header + body) bằng khóa phiên đàm phán qua ECDHE và xác thực danh tính server bằng chứng chỉ số X.509 (CA). Nếu kết nối là HTTPS, M2 dù chặn được 100% gói tin qua ARP Spoofing cũng chỉ thấy bản mã nhị phân (và `PacketObserver` hiện tại sẽ bỏ qua vì không khớp tiền tố HTTP).
- Để vượt qua HTTPS trong tấn công MITM thực tế, kẻ tấn công buộc phải dùng kỹ thuật **SSL Stripping** (hạ cấp `https://` về `http://`) hoặc **Rogue CA / Chứng chỉ giả** — cả hai đều bị chặn trên web hiện đại nhờ **HSTS ([RFC 6797](https://www.rfc-editor.org/rfc/rfc6797))**, HSTS Preload list và cảnh báo chứng chỉ nghiêm ngặt của trình duyệt.
- Tuy nhiên, L2 MitM ngoài thực tế vẫn cực kỳ nguy hiểm với: giao thức nội bộ không mã hóa (HTTP nội bộ, SNMPv1/v2c, Telnet, Modbus/ICS, DNS plaintext → DNS Spoofing), hoặc dùng để **gây mất kết nối (ARP Blackhole DoS)** khi kẻ tấn công tắt `ip_forward`!

---

## 6. Luồng từ nút LAUNCH đến worker Python

Các file chính tham gia luồng chạy S2: [app.js](../../attacker/public/app.js), [server.ts](../../attacker/src/server.ts), [catalog.ts](../../attacker/src/attacks/catalog.ts), [runs.ts](../../attacker/src/services/runs.ts), [telemetry.ts](../../attacker/src/services/telemetry.ts), [common.py](../../attacker/scripts/common.py) và [arp_spoof.py](../../attacker/scripts/arp_spoof.py).

```mermaid
sequenceDiagram
    participant UI as Giao diện M2 (Web UI)
    participant API as Attacker Controller (:9000)
    participant W as Worker Python (arp_spoof.py)
    participant K as Linux Kernel trên M2
    participant G as God-View M3 (:4000)
    UI->>API: POST /api/v1/runs { scenario: "S2", parameters }
    API->>API: Validate tham số, tạo run_id, lưu trạng thái STARTING
    API->>W: spawn(python3, ['-u', 'arp_spoof.py'], shell: false) + gửi JSON qua stdin
    W-->>API: {"type": "ready"} qua stdout (NDJSON)
    API-->>G: RUN_STATE (RUNNING) & WORKER_EVENT qua outbox
    W->>W: Kiểm tra interface, subnet, route trực tiếp & discover MAC M1/M3
    W->>K: Bật ip_forward, tắt send_redirects, chèn 2 rule iptables FORWARD, mở PacketObserver
    W-->>API: progress (stage: ARP_BASELINE)
    loop Trong giới hạn duration_sec (mặc định 8s, mỗi interval_sec = 2s)
        W->>K: Gửi ARP giả tới M1 rồi tới M3 (kiểm tra Stop trước từng gói)
        W-->>API: progress (ARP_PACKET_CAPTURED từng lô 50 gói + ARP_REPLY_SENT)
    end
    W->>K: finally: Gửi 6 vòng khôi phục từng phía đã tác động (0.25s/vòng)
    W->>K: Dừng Observer, xóa 2 rule FORWARD, khôi phục sysctl, đóng socket
    W-->>API: {"type": "result", ...}
    API->>API: Chốt trạng thái COMPLETED / STOPPED / FAILED
    API-->>UI: Cập nhật History, Events, tự mở tab Loot nếu bắt được HTTP
    API-->>G: Kết quả cuối & telemetry
```

**Các chi tiết cài đặt cần nắm trong Controller:**
- `spawnHostRun()` khởi chạy worker với `shell: false` và `detached: true` (trên Linux) để tránh command injection và khi bấm **STOP** có thể gửi `SIGTERM` tới cả process group (`process.kill(-pid, 'SIGTERM')`), sau `graceMs` (5 giây) mới leo thang `SIGKILL`.
- Worker giao tiếp với Controller theo giao thức **NDJSON** trên `stdout` (`ready`, `progress`, `result`, `error`), tối đa buffer 16 MB; watchdog mặc định 45 giây.
- **Lịch sử & Outbox:** [telemetry.ts](../../attacker/src/services/telemetry.ts) ghi journal từng run vào `.data/<run_id>.jsonl` và dùng thư mục `outbox/` (tối đa 500 event, flush mỗi 2 giây) để gửi sự kiện sang God-View. Chỉ số `Pending telemetry` trên UI phản ánh số file đang chờ trong outbox, **không phải** số gói ARP đang bay trên LAN.
- **Xóa lịch sử (`Clear History`):** `DELETE /api/v1/runs` gọi `runs.clearHistory()` và `telemetry.clearHistory()`, xóa các phiên đã kết thúc nhưng luôn giữ lại phiên đang chạy (`active_kept`).

| Tham số S2 | Ý nghĩa trong code | Giới hạn (`catalog.ts` & `arp_spoof.py`) |
| --- | --- | --- |
| `duration_sec` | Thời gian vòng lặp gửi gói ARP giả | `1–15` giây, mặc định `8` |
| `interval_sec` | Khoảng nghỉ giữa các lượt gửi (`wait_stop`) | `1–5` giây, mặc định `2` |
| `observe` | Bật `PacketObserver` và phát sự kiện tiến độ trong vòng lặp | `0` hoặc `1`, mặc định `1` |

Thời gian hiển thị trong bảng History thường dài hơn `duration_sec` khoảng 2–3 giây vì bao gồm bước `discover()` MAC hai đầu (mỗi đầu tối đa 0,8s) và pha khôi phục 6 vòng × 0,25s = 1,5s. Lưu ý `observe=0` chỉ tắt observer và event `ARP_REPLY_SENT`, **không** tắt bản thân vòng gửi gói giả.

---

## 7. Giải phẫu worker `arp_spoof.py` và các ràng buộc mạng thực tế

1. **Kiểm tra đầu vào — `limits()`, `private_ip()`, `mac()`**
   - `private_ip()` chỉ chấp nhận 3 dải IPv4 riêng theo **[RFC 1918](https://www.rfc-editor.org/rfc/rfc1918)** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), chặn IP công cộng, loopback `127.0.0.1` và multicast.
   - `mac()` kiểm tra định dạng 6 byte hex, loại `00:00:00:00:00:00` và kiểm tra bit ít trọng số nhất của octet đầu (`int(value[:2], 16) & 1`). Theo chuẩn **IEEE 802.3**, bit I/G (Individual/Group) bằng `1` là địa chỉ **multicast/broadcast** (như `ff:ff:ff:ff:ff:ff` hoặc `01:00:5e:...`), không hợp lệ làm MAC unicast của một host.

2. **Chọn interface và kiểm tra topology — `interface_for()`**
   - Đòi hỏi 3 IP (`target`, `peer`, `local`) đôi một khác nhau và nằm trong cùng một subnet của interface đang `UP` trên M2 (không được là địa chỉ mạng hay địa chỉ broadcast).
   - Chạy `ip -j route get <ip>` để bảo đảm tuyến tới cả M1 và M3 là **kết nối trực tiếp L2** trên cùng interface (không đi qua router/gateway).
   - Chạy `ip -j route show default` và **từ chối nếu M1 hoặc M3 trùng với Default Gateway** — đây là chốt an toàn lab (safety guardrail) để tránh vô tình đầu độc gateway của hotspot/router làm mất Internet toàn bộ thiết bị xung quanh.

3. **Khám phá & xác minh MAC thật — `discover()`**
   - Chủ động phát Broadcast ARP Request (`Ether dst=ff:ff:ff:ff:ff:ff`, `ARP op=1`) hỏi MAC của M1 và M3, chờ 0,8 giây.
   - Chỉ tiếp tục nếu nhận **đúng 1 địa chỉ MAC duy nhất** (khác `MAC_M2`). Nếu có nhiều MAC cùng trả lời cho 1 IP (dấu hiệu xung đột IP hoặc đã có ai khác đang ARP spoof), worker dừng ngay với `PrerequisiteError`.
   - Nếu cấu hình có `S2_TARGET_MAC` / `S2_CLIENT_MAC`, MAC vừa học phải khớp baseline.
   - **Từ chối khi `target_mac == peer_mac`:** Trong thực tế mạng Wi-Fi khách sạn, quán cà phê, doanh nghiệp hoặc một số hotspot điện thoại, Access Point bật **Client/AP Isolation** hoặc **Proxy ARP ([RFC 1027](https://www.rfc-editor.org/rfc/rfc1027))** — khi đó AP tự đứng ra trả lời ARP bằng chính MAC của AP cho mọi máy con. Kiểm tra này giúp phát hiện sớm môi trường Wi-Fi không cho phép L2 trực tiếp giữa các client.

4. **Khóa theo Network Namespace — `execute()`**
   - Yêu cầu Linux và thư viện Scapy.
   - Dùng `os.stat('/proc/self/ns/net').st_ino` kết hợp `fcntl.flock(..., LOCK_EX | LOCK_NB)` trên `/tmp/pbl4-s2-<inode>.lock`. Trong Linux thực tế, mỗi container/network namespace có bảng routing và `sysctl` mạng độc lập; khóa theo inode namespace giúp hai tiến trình S2 trong cùng namespace không tranh chấp khi bật/khôi phục `ip_forward`, mà vẫn cho phép các namespace tách biệt (như container khác nhau) chạy độc lập.

---

## 8. IPv4 Forwarding, Linux Netfilter và bẫy ICMP Redirect trên Máy 2

Nếu M2 chỉ đầu độc ARP mà **không** bật chuyển tiếp gói tin (IPv4 forwarding), M2 sẽ âm thầm vứt bỏ các gói có IP đích khác `IP_M2` — biến cuộc tấn công từ **MITM (nghe lén)** thành **ARP Blackhole DoS (cắt mạng nạn nhân)**.

Lớp `Forwarding` trong [arp_spoof.py](../../attacker/scripts/arp_spoof.py) giải quyết trọn vẹn bài toán chuyển tiếp trên Linux kernel:

### 8.1. Snapshot và khôi phục `sysctl` + tránh hiệu ứng phụ của `ip_forward`

`Forwarding.enable()` đọc và lưu toàn bộ giá trị hiện có của:
- `/proc/sys/net/ipv4/ip_forward`
- Với mọi interface trong `/proc/sys/net/ipv4/conf/*`: 3 tham số `forwarding`, `accept_redirects`, `send_redirects`.

Theo [tài liệu Linux Kernel IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html), việc thay đổi `/proc/sys/net/ipv4/ip_forward` (chuyển máy từ vai trò *Host* sang *Router* theo RFC 1812) sẽ **tự động reset** nhiều tham số `forwarding` và `redirects` của tất cả các interface khác về giá trị mặc định. Do đó worker chỉ bật `ip_forward = 1` và `conf/<iface>/forwarding = 1`, đồng thời ghi trả lại nguyên trạng các interface không liên quan (`other0`, v.v.).

### 8.2. Tại sao phải tắt `send_redirects = 0`? (Kiến thức mạng thực tế — RFC 792)

Trong mô hình ARP MITM, gói tin từ M3 đi vào interface `wlo1` của M2 rồi lại được M2 định tuyến **đi ra chính interface `wlo1`** để tới M1 (hiện tượng **Hairpin Routing / One-arm Routing**).

Theo **[RFC 792](https://www.rfc-editor.org/rfc/rfc792)**, khi một router Linux phát hiện gói tin đi vào và đi ra cùng một subnet trên cùng interface, kernel mặc định sẽ tự động gửi bản tin **ICMP Redirect (Type 5, Code 1 — Redirect Datagram for the Host)** ngược về cho nạn nhân với thông điệp: *"Gói này gửi thẳng tới đích được, đừng gửi vòng qua tôi nữa!"*.
- Nếu không tắt `send_redirects`, nạn nhân sẽ nhận ICMP Redirect, cập nhật route cache đi thẳng (làm hỏng MITM) hoặc để lộ dấu hiệu bất thường trên Wireshark/IDS.
- Vì thế `Forwarding.enable()` bắt buộc ghi `0` vào `conf/all/send_redirects` và `conf/<iface>/send_redirects`, rồi khôi phục lại trong `restore()`.

### 8.3. Hai rule `iptables FORWARD` và luồng gói tin Linux Netfilter

Worker cài **2 rule `FORWARD`** ở vị trí đầu bảng (`-I FORWARD 1`) và kiểm chứng ngay bằng `-C` trước khi phát bất kỳ gói ARP giả nào:
- Chiều M1 → M3 (`pbl4-s2-<run_id>-target`): `-i <iface> -o <iface> -s <M1> -d <M3> -m mac --mac-source <MAC_M1> -j ACCEPT`
- Chiều M3 → M1 (`pbl4-s2-<run_id>-client`): `-i <iface> -o <iface> -s <M3> -d <M1> -m mac --mac-source <MAC_M3> -j ACCEPT`

Mục đích là bảo đảm dù policy mặc định của chain `FORWARD` trên Linux M2 đang là `DROP` (rất hay gặp trên máy cài Docker, UFW hoặc firewalld!), đúng 2 luồng giữa M1 và M3 vẫn được phép chuyển tiếp, đồng thời không mở toang chuyển tiếp cho các máy khác trong LAN. Nếu rule thứ 2 thất bại, `restore()` tự gỡ ngược các rule đã thử tạo và trả lại sysctl.

**Phân biệt Netfilter hook giữa M2 và M1 ([iptables(8)](https://man7.org/linux/man-pages/man8/iptables.8.html)):**

```text
Gói tin đến NIC ──► PREROUTING ──► [Quyết định định tuyến]
                                      ├── IP đích là chính máy này ──► INPUT   (Defense Agent trên M1 dùng ở đây)
                                      └── IP đích là máy khác      ──► FORWARD (Worker S2 trên M2 dùng ở đây) ──► POSTROUTING
```

| Nơi chạy | Chain `iptables` | Tác dụng trong dự án |
| --- | --- | --- |
| **M2** (`arp_spoof.py`) | `FORWARD` | Cho phép chuyển tiếp 2 chiều `M1 ↔ M3` (ràng buộc theo interface, IP và MAC nguồn) |
| **M1** (`lan_defense.py`) | `INPUT` | Giới hạn SYN (`:18000`) và chặn TCP (`:22, :18000`) từ M2 đi vào dịch vụ trên M1 |

> **Thực tế quan trọng:** `iptables` chỉ xử lý gói IPv4 (Layer 3/4), **không thể chặn frame ARP (Layer 2)**. Trên Linux thực tế, muốn lọc frame ARP ở kernel phải dùng `arptables`, `ebtables` hoặc `nftables` họ bảng `arp` — còn trong PBL4, M1 dùng cơ chế **Static ARP (`ip neigh`)**.

---

## 9. PacketObserver và Tab Loot (HTTP Observer, Ghép Segment, Smart Search & Modal JSON)

So với phiên bản cũ, bản code hiện tại (`4bc7502`) đã nâng cấp toàn diện cả `PacketObserver` trong [arp_spoof.py](../../attacker/scripts/arp_spoof.py) lẫn giao diện **Loot** trong [app.js](../../attacker/public/app.js).

### 9.1. Bộ lọc và cách `PacketObserver` bắt gói HTTP

1. **Lắng nghe L2 với BPF:** Mở `scapy.conf.L2listen(iface=iface, filter='ip and host <M1> and host <M3>')` (nếu BPF lỗi sẽ fallback lắng nghe toàn interface rồi lọc bằng Python).
2. **Loại gói echo của chính M2:** Bỏ qua mọi frame có `Ether.src == MAC_M2`. Tại sao? Khi M2 chuyển tiếp một gói từ M3 sang M1, socket L2 trên `iface` sẽ thấy gói đó **2 lần**: lần 1 khi đi vào (`Ether.src = MAC_M3`) và lần 2 khi M2 phát ra (`Ether.src = MAC_M2`). Lọc `Ether.src == own_mac` giúp tránh đếm trùng gấp đôi.
3. **Đếm bằng chứng chiều từ Target:** Trước khi lọc HTTP, nếu `src_ip == target` và (`eth_src == target_mac` hoặc không có header Ether), observer tăng `forwarded_from_target += 1`.
4. **Chỉ giữ lưu lượng HTTP plaintext (`_summarize_http_packet`):**
   - Kiểm tra gói phải có đủ `IP` + `TCP` + `Raw` payload và bắt đầu bằng một trong 8 tiền tố HTTP (`GET `, `POST `, `PUT `, `DELETE `, `PATCH `, `HEAD `, `OPTIONS `, `HTTP/`).
   - Mọi nhiễu không phải HTTP (TCP handshake/ACK không payload, ICMP ping, TLS/HTTPS nhị phân) đều bị bỏ qua khỏi danh sách gói trong Loot để người demo tập trung đúng vào dữ liệu ứng dụng.
5. **Không còn giới hạn 40 gói:** Observer giữ **toàn bộ** thông điệp HTTP bắt được (`captured_packets_truncated` luôn là `False`) và phát dần về Controller/UI theo từng lô `EVENT_PACKET_BATCH_SIZE = 50` qua sự kiện `ARP_PACKET_CAPTURED`.

### 9.2. Ghép nhiều TCP segment (`_pending_body`) — Liên hệ thực tế TCP Segmentation

Trong thực tế mạng theo **[RFC 9293 (TCP)](https://www.rfc-editor.org/rfc/rfc9293)**, TCP là luồng byte (*byte stream*), không phải từng gói thông điệp độc lập. Một HTTP Request/Response lớn (hoặc do Node.js/Express gọi `writeHead()` rồi mới ghi body, hoặc vượt quá **MTU 1500 byte** của Ethernet) rất hay bị tách làm **2 hoặc nhiều TCP segment**: segment 1 chứa HTTP Header (`HTTP/1.1 200 OK\r\n...`), segment 2 mới chứa JSON Body (`{"ok":true,...}`).

Nếu chỉ kiểm tra từng packet đơn lẻ, segment 2 không bắt đầu bằng `HTTP/` sẽ bị vứt bỏ và Loot sẽ bị mất toàn bộ phần body! Để xử lý vấn đề thực tế này, `PacketObserver` cài đặt cơ chế **ghép segment theo flow**:
- Khi thấy segment mở đầu HTTP, observer tạo entry và lưu tham chiếu vào `self._pending_body[(src_ip, sport, dst_ip, dport)]`.
- Khi các segment TCP tiếp theo trên cùng 4-tuple tới, payload được nối tiếp vào `entry['preview']`, cộng dồn `entry['length']` và đánh dấu `seq` vào `self._dirty_seqs`.
- Khi `drain_new()` chạy, những entry vừa được nối thêm body sẽ được phát lại để UI cập nhật ngay lập tức.
- Giới hạn mỗi payload là **`MAX_PAYLOAD_PREVIEW = 16384` byte (16 KB)**; flow tự giải phóng khi chạm ngưỡng 16 KB hoặc gặp cờ `FIN` (`F`) / `RST` (`R`).

**Giới hạn kỹ thuật cần hiểu rõ (để so với Wireshark / Suricata / Zeek):**
- Đây là ghép nối nhẹ theo thứ tự gói đến (*arrival order*), **chưa phải bộ TCP Stream Reassembly đầy đủ**: chưa sắp xếp lại gói đến sai thứ tự (*out-of-order TCP sequence numbers*), chưa khử gói truyền lại (*TCP retransmission*), chưa giải mã `Transfer-Encoding: chunked` hay nén `gzip`/`br`, và không giải mã TLS.
- Hàm `_sanitize_preview()` thay thế ký tự điều khiển hoặc chuyển sang chuỗi hex `[binary ...B]` nếu tỷ lệ ký tự in được < 65%. **Hàm này không ẩn (redact) mật khẩu, cookie hay JWT** — dữ liệu nhạy cảm trên HTTP plaintext vẫn hiện nguyên văn để phục vụ minh chứng tấn công trong lab.

### 9.3. Tính năng mới trên giao diện Tab Loot ([app.js](../../attacker/public/app.js))

| Thành phần UI | Chức năng thực tế trong code |
| --- | --- |
| **Smart Search** (`tokenizePacketQuery`, `matchesPacketSearch`) | Lọc realtime bằng nhiều từ khóa (AND), hỗ trợ cụm trong ngoặc kép `"200 ok"`, toán tử cấu trúc (`method:post`, `status:200`, `code:4`, `dir:req` / `dir:res`, `src:`, `dst:`, `port:18000`, `path:/api/auth`, `body:admin`, `seq:#12`) và loại trừ nhiễu bằng dấu `-` hoặc `!` (vd: `-telemetry`, `-port:4000`). |
| **Packet Inspection Modal** (`openPacketModal`, `formatPacketPayload`) | Bấm vào một dòng gói HTTP sẽ mở modal kiểu God-View hiển thị metadata (`#seq · proto · src → dst · length · flags`) và **tự động format đẹp JSON body** (`JSON.stringify(JSON.parse(body), null, 2)`). Nếu packet đang nhận thêm TCP segment, modal tự cập nhật nội dung mà giữ nguyên vị trí cuộn. |
| **Copy JSON / Download** | Xuất dữ liệu dạng JSON (chỉ xuất tập gói đang khớp bộ lọc Smart Search hiện tại). |
| **Ngữ cảnh Tab Loot** | Tự ẩn tab Loot khi chọn kịch bản `S3` (DDoS L7); tự động chuyển sang tab Loot khi một lượt chạy `S1` hoặc `S2` vừa kết thúc có dữ liệu thu được. |

---

## 10. Khôi phục từng endpoint khi S2 kết thúc & Đọc đúng trường kết quả

### 10.1. Cơ chế khôi phục an toàn từng phía (`per-endpoint cleanup`)

Trong vòng lặp gửi gói của `run()`:
- Ngay **trước** lệnh `sender.send(forged[side])`, worker thêm `side` (`'target'` hoặc `'client'`) vào tập `attempted`. Lý do phòng thủ: ngay cả khi lời gọi socket báo lỗi, frame vẫn có thể đã kịp đi ra card mạng; đánh dấu trước bảo đảm phía đó luôn được khôi phục.
- Trước mỗi lần gửi tới từng phía đều có `check_stop()`. Nếu người dùng bấm **STOP** sau khi đã gửi tới M1 nhưng trước khi gửi tới M3, chỉ có `'target'` nằm trong `attempted`, nên pha khôi phục chỉ gửi frame sửa cho M1.
- Trong khối `finally`:
  1. Gửi **6 vòng** frame khôi phục xen kẽ cho từng phía có trong `attempted`, cách nhau `0,25` giây (bình thường 2 phía × 6 vòng = **12 gói khôi phục**).
  2. Mỗi lời gọi gửi được bọc `try/except` riêng: lỗi khôi phục bên Client không làm gián đoạn việc khôi phục bên Target. Nếu một phía không gửi thành công được lần nào (`== 0`), worker ghi `arp_restore_target` hoặc `arp_restore_client` vào `cleanup_errors`.
  3. **Giữ IPv4 forwarding hoạt động** trong suốt pha gửi khôi phục để các gói đang dở dang không bị rơi đột ngột, sau đó mới dừng observer, xóa 2 rule `FORWARD`, trả sysctl về nguyên trạng và đóng socket.

### 10.2. Chi tiết Wi-Fi thực tế trên frame khôi phục

Trong frame khôi phục:
- `Ether.src` **vẫn giữ là `MAC_M2`** (MAC thật của card mạng M2).
- `ARP.hwsrc` mang **`real_mac`** (`MAC_M3` khi gửi cho M1, `MAC_M1` khi gửi cho M3).

**Tại sao không đặt `Ether.src = real_mac`?** Trên mạng không dây chuẩn **IEEE 802.11 (Wi-Fi)**, Access Point kiểm tra khớp giữa địa chỉ Transmitter Address (TA) của frame với danh sách thiết bị đã liên kết (associated stations). Nếu M2 phát frame có Ethernet source giả thành MAC máy khác, nhiều card Wi-Fi / AP sẽ lặng lẽ hủy frame đó ngay ở tầng vô tuyến! Giữ `Ether.src = MAC_M2` và đặt MAC thật ở tầng ARP (`hwsrc`) giúp gói khôi phục vượt qua Wi-Fi ổn định hơn.

### 10.3. Cách đọc chính xác các trường kết quả của S2

| Trường trong `measurements` / `result` | Điều code thực sự biết (và giới hạn) |
| --- | --- |
| `arp_mode` | Luôn là `'BIDIRECTIONAL'` |
| `send_calls_by_endpoint` | `{ target: N, client: M }` — số lời gọi `sender.send()` gói giả thành công cho từng phía |
| `send_calls_succeeded` | Tổng `target + client` lời gọi gửi gói giả thành công |
| `restore_send_calls_by_endpoint` | `{ target: 6, client: 6 }` (bình thường) — số lần gửi gói khôi phục thành công cho từng phía |
| `restore_send_calls_succeeded` | Tổng số lần gửi khôi phục thành công (bình thường là `12`) |
| `target_cache_verified`, `client_cache_verified` | Luôn khởi tạo `false` — worker trên M2 **không** đọc được trực tiếp bảng ARP của M1 hay M3 |
| `captured_packet_total` | Tổng số thông điệp HTTP mà `PacketObserver` ghi nhận |
| `captured_packets_truncated` | Hiện luôn là `false` (không còn cắt ở mốc 40 gói; tuy nhiên từng payload vẫn cắt ở 16 KB) |
| `forwarding_path_verified` | `true` khi `forwarded_from_target > 0` (đã thấy ít nhất 1 gói IPv4 từ M1 với `Ether.src == MAC_M1` đi vào M2). **Lưu ý:** chưa xác nhận chiều M3 → M1 và chưa xác nhận M3 đã nhận được gói chuyển tiếp! |
| `cleanup_errors` | Danh sách bước dọn dẹp lỗi (`arp_restore_target`, `arp_restore_client`, `forward_rule`, đường dẫn sysctl, `sender_close`) |
| `cleanup_pending` | `true` nếu `cleanup_errors` không rỗng hoặc worker bị dừng đột ngột chưa chạy xong `finally` |
| `outcome` | `'OBSERVED'` khi chạy trọn vẹn không lỗi; `'INCONCLUSIVE'` khi bị hủy (`STOP`), có lỗi thực thi hoặc lỗi dọn dẹp |

> **Rủi ro dừng cưỡng bức:** Cơ chế tự khôi phục dựa vào khối `finally` của Python. Nếu tiến trình bị `SIGKILL` (`kill -9`), máy M2 mất điện hoặc rớt Wi-Fi đột ngột, nhánh `finally` sẽ không chạy được — khi đó bảng ARP nạn nhân chỉ tự hồi phục sau khi entry động hết hạn (hoặc gửi lệnh reset/xóa ARP cache thủ công).

---

## 11. Khiên Network L1 trên Máy 1 và đối chiếu phòng thủ thực tế doanh nghiệp

### 11.1. Ba cơ chế trong [lan_defense.py](../../integration/lan_defense.py)

| Cơ chế | Tác động thực tế trên Linux M1 | Cách điều khiển |
| --- | --- | --- |
| **Static ARP** (`Firewall.binding`) | Ghim `IP_M3 → MAC_M3` với trạng thái `nud permanent` trên interface LAN của M1 | Bật/tắt **Khiên L1** (`POST /api/defense/l1`) |
| **Lọc SYN** (`hashlimit`) | `iptables INPUT` lọc TCP `--syn` từ M2 tới `:18000` vượt ngưỡng `50/sec`, `burst 100` (`srcip`) | Bật/tắt **Khiên L1** (`POST /api/defense/l1`) |
| **IP Ban** (`DROP`) | `iptables INPUT` hủy TCP từ M2 tới cổng `22` và `18000` trên M1 | API Blocklist riêng (`POST /api/blocklist/block`) |

**Cần phân biệt rạch ròi:**
- Bật **Khiên L1 (`network_shield`)** chỉ bật đồng thời **Static ARP + lọc SYN**, không tự thêm rule `ban`.
- Với S2, cơ chế **duy nhất trực tiếp chống đầu độc bảng ARP trên M1** là **Static ARP**. Hai rule `iptables` kia đều lọc `-p tcp`, nên bản thân chúng không thể ngăn frame ARP (Layer 2).
- Ngưỡng `50 SYN/sec, burst 100` giới hạn tốc độ mở **kết nối TCP mới** (chống **SYN Flood** làm đầy SYN backlog queue — liên hệ thực tế [RFC 4987 TCP SYN Flooding & SYN Cookies](https://www.rfc-editor.org/rfc/rfc4987)), không phải số request HTTP/giây (vì HTTP/1.1 Keep-Alive tái sử dụng 1 kết nối TCP cho nhiều request).

### 11.2. Liên hệ thực tế: Doanh nghiệp bảo vệ ARP ngoài đời như thế nào?

Hội đồng rất hay hỏi: *"Static ARP có dùng được cho mạng công ty 500 máy không?"*. Câu trả lời chuẩn xác theo thực tế vận hành mạng (Network Security Engineering):
- **Giới hạn của Static ARP:** Chỉ khả thi cho hạ tầng nhỏ, IP tĩnh hoặc thiết bị tối quan trọng (như ghim MAC của Default Gateway trên Server quan trọng). Ở mạng doanh nghiệp dùng DHCP động, laptop/điện thoại ra vào liên tục (BYOD), ghim Static ARP thủ công trên từng máy **không thể mở rộng (unscalable)** và gây sự cố mạng ngay khi thay đổi thiết bị/card mạng.
- **Chuẩn phòng thủ tầng 2 thực tế trên Switch doanh nghiệp:**
  1. **DHCP Snooping + DAI (Dynamic ARP Inspection):** Switch quản lý (Cisco, Aruba, Juniper...) lắng nghe luồng DHCP hợp pháp để xây dựng bảng *DHCP Snooping Binding Table* (`IP ↔ MAC ↔ VLAN ↔ Switch Port`). Khi một cổng không tin cậy (*untrusted port*) gửi gói ARP có cặp `IP–MAC` lệch bảng này, Switch **chặn (drop) ngay tại cổng Switch** trước khi frame kịp lan tới nạn nhân!
  2. **Port Security & IEEE 802.1X (NAC):** Giới hạn số lượng MAC trên mỗi cổng switch và xác thực thiết bị/người dùng qua RADIUS trước khi cấp quyền vào LAN.
  3. **Private VLAN (RFC 5517) / AP Isolation:** Cô lập các máy trạm không cho giao tiếp L2 trực tiếp với nhau, chỉ cho phép đi lên gateway.
  4. **Giám sát chủ động trên Host/LAN:** Công cụ như **arpwatch**, **XArp**, **arpON** (Static/Dynamic ARP inspection trên Linux) cảnh báo khi thấy MAC thay đổi bất thường (tương tự ý tưởng `host_agent.py` + `lan_packets.py` trong PBL4).
  5. **Phòng thủ theo chiều sâu (Defense-in-Depth / Zero Trust):** Không bao giờ đặt trọn niềm tin vào tầng 2. Dùng **TLS/HTTPS + HSTS** (tầng 7), **SSH host key verification** (chống MITM SSH), **IPsec / WireGuard / mTLS** (mã hóa xác thực end-to-end) để ngay cả khi L2 bị chiếm, dữ liệu vẫn an toàn.
  6. **Ghi chú về IPv6:** IPv6 không dùng ARP mà dùng **NDP (Neighbor Discovery Protocol — RFC 4861)** chạy trên ICMPv6. Trong mạng IPv6 cũng có tấn công tương đương là *NDP Spoofing / Rogue RA*, được chống bằng **RA Guard (RFC 6105)**, **DHCPv6 Guard** và **SEND (RFC 3971)**.

---

## 12. Luồng bật Khiên L1 từ God-View xuống Linux M1

```mermaid
sequenceDiagram
    participant UI as Dashboard God-View (M3)
    participant GV as God-View Backend (M3 :4000)
    participant DA as Defense Agent (M1 :18080)
    participant OS as Linux Kernel (M1)
    UI->>GV: POST /api/defense/toggle { layer: "l1", enabled: true }
    GV->>GV: setLayer('l1', true) đổi trạng thái cục bộ trước
    GV->>DA: POST /api/defense/l1 { enabled: true }
    DA->>DA: Xác minh IP nguồn == M3, không có Origin, đối chiếu /api/lan/config
    DA->>OS: iptables -I INPUT (rule SYN) & ip neigh replace ... nud permanent
    DA->>OS: Đọc lại iptables -C & ip -j neigh để xác nhận
    DA-->>GV: HTTP 200 { success: true, syn_filter, managed_arp } hoặc 503
    GV-->>UI: Broadcast trạng thái kèm agent_synced / agent_error
```

**Chốt kiểm soát truy cập trên Defense Agent ([lan_defense.py](../../integration/lan_defense.py), [lan_scope.py](../../integration/lan_scope.py)):**
- `Agent.verify_request()` và `Handler` chỉ chấp nhận kết nối từ IP Monitor (`M3`), từ chối request có header `Origin` (ngăn tấn công **CSRF** từ trình duyệt khác trên M3), giới hạn body ≤ 4096 byte, bắt buộc `Content-Type: application/json` và không cho phép `Transfer-Encoding`.
- Trước khi bật khiên, `scope.check_monitor()` gọi ngược về `GET /api/lan/config` của God-View để đối chiếu lại đúng bộ 3 IP và kiểm tra `M3` nằm trong whitelist còn `M2` không nằm trong whitelist.

**Điểm bẫy đồng bộ cần kiểm tra khi demo ([defense.ts](../../god-view/backend/src/defense.ts)):**
- `TargetDefense.setLayerAndSync()` cập nhật `this.l1Network` ở bộ nhớ God-View **trước** khi gọi HTTP xuống Defense Agent.
- Nếu Agent tắt, sai cổng hoặc từ chối (`HTTP 503`), hàm trả `agent_synced: false` và `agent_error`, nhưng route `/api/defense/toggle` vẫn trả `success: true` với trạng thái cục bộ đã bật!
- Vì vậy, **nút khiên sáng màu ON trên web chưa đủ chứng minh kernel Linux M1 đã ghim Static ARP** — luôn kiểm tra `agent_synced: true` và chạy `ip neigh show` trực tiếp trên M1.

---

## 13. `Firewall.binding()` bảo vệ bảng ARP trên M1 như thế nào?

Hàm `binding(permanent)` trong [lan_defense.py](../../integration/lan_defense.py) quản lý an toàn entry của M3 trên interface LAN của M1 dựa trên hai cờ nội bộ:
- `mac_verified`: tiến trình Agent đã từng xác minh MAC động của M3 khớp với `--monitor-mac`.
- `pinned`: entry `PERMANENT` hiện tại là do chính Agent này tạo ra (ownership).

**Quy tắc an toàn rất chặt chẽ trong code:**
1. **Lần ghim đầu tiên:** Yêu cầu bảng neighbor của M1 đã có entry động hợp lệ (`REACHABLE`, `DELAY`, `STALE` hoặc `PROBE`) **và** MAC hiện tại phải khớp đúng `--monitor-mac`. Nếu M1 đã bị đầu độc *trước* khi Agent kịp xác minh baseline lần đầu, Agent sẽ từ chối và báo lỗi để tránh ghim nhầm!
2. **Tôn trọng cấu hình sẵn của quản trị viên:** Nếu trước khi Agent chạy đã có sẵn entry `PERMANENT` khớp `--monitor-mac`, Agent đánh dấu `mac_verified = True` nhưng giữ `pinned = False` (không nhận quyền sở hữu để lúc tắt khiên không xóa mất cấu hình tay của admin). Nếu có sẵn `PERMANENT` nhưng *khác* MAC, Agent từ chối ghi đè.
3. **Phục hồi từ trạng thái bị đầu độc:** Một khi `mac_verified == True`, nếu khiên đang tắt khiến M1 bị S2 đổi sang `MAC_M2`, lúc bật lại khiên (thủ công hoặc qua Auto-Mitigation), Agent sẽ ghi đè ngay bằng:
   ```bash
   ip neigh replace <IP_M3> lladdr <MAC_M3> dev <iface> nud permanent
   ```
   rồi đọc lại `ip -j neigh` để xác minh chắc chắn trạng thái đã thành `PERMANENT` và MAC đúng.
4. **Tắt khiên và rollback:** Khi tắt binding mà Agent sở hữu, code đưa entry về `nud stale` (nhả lại cho ARP động). Nếu trong `network_shield()` bước ghim ARP lỗi sau khi đã cài rule SYN, khối `except` sẽ tự rollback rule SYN về trạng thái cũ.

**Lưu ý khi khởi động & dừng Agent (`main()`):**
- Nếu chạy `lan_defense.py` kèm cờ `--monitor-mac`, Agent gọi `firewall.binding(True)` **ngay lúc khởi động** (tương tự với `--syn-filter`). Do đó nếu demo pha "Khiên TẮT", cần kiểm tra kỹ xem khiên đã thực sự được tắt xuống `STALE` trên M1 chưa!
- Khi dừng Agent bằng `SIGINT`/`SIGTERM`, khối `finally` gọi `firewall.reset()` để gỡ các rule `iptables`, nhả Static ARP (nếu `pinned=True`) và khôi phục L2.

---

## 14. God-View phát hiện ARP Spoofing từ đâu? (3 nguồn bằng chứng & điểm mù hai chiều)

| Nguồn telemetry | File chính | Dữ liệu mang về God-View | Mức bằng chứng |
| --- | --- | --- | --- |
| **1. Sniffer trên M1** | [lan_packets.py](../../integration/lan_packets.py) | Metadata gói ARP/TCP thực sự đi vào NIC của M1 | **Trực tiếp ở tầng gói tin** (nhìn thấy gói ARP giả tới M1) |
| **2. Host Telemetry trên M1** | [host_agent.py](../../integration/host_agent.py), [lan_agent.py](../../integration/lan_agent.py) | Bảng `/proc/net/arp` trên M1 đối chiếu `HOST_AGENT_PEER_MAC` | **Trực tiếp ở trạng thái OS** (xác nhận cache M1 có đổi không) |
| **3. Attacker Event Stream** | [arp_spoof.py](../../attacker/scripts/arp_spoof.py), [telemetry.ts](../../attacker/src/services/telemetry.ts) | Sự kiện vòng đời S2 (`RUNNING`, `progress`, `result`) từ M2 | **Gián tiếp** (chỉ biết worker S2 đang chạy, chưa chứng minh M1 bị đổi cache) |

### Chi tiết kỹ thuật thực tế của từng nguồn

- **Đọc `/proc/net/arp` ([host_agent.py](../../integration/host_agent.py)):** Hàm `neighbors()` chỉ nhận các dòng có `hardware == 0x1` (`ARPHRD_ETHER` — Ethernet) và `flags & 0x2` (`ATF_COM` — ánh xạ đã hoàn tất theo `<linux/if_arp.h>`). Trong chế độ LAN thật ([lan_agent.py](../../integration/lan_agent.py) truyền `application_dir`), nó lọc riêng dòng của `client_ip` (`M3`). Chỉ khi có `HOST_AGENT_PEER_MAC` hợp lệ, agent mới gắn `expected_mac` và cờ `spoofed` vào trường `arp_table` để tạo phán quyết; nếu thiếu baseline, chỉ gửi `arp_neighbors` thô.
- **Bắt gói an toàn bằng `SNAPLEN = 48` ([lan_packets.py](../../integration/lan_packets.py)):**
  - Dùng `pcapy` với `SNAPLEN = 48` byte — đúng bằng **14B Ethernet + 20B IPv4 + 14B đầu TCP (đến byte cờ Flags)**, hoàn toàn **không đọc payload ứng dụng**. Đây là thực hành thực tế rất chuẩn về **Privacy-by-Design** và tối ưu hiệu năng cho network sensor/IDS (giảm băng thông copy từ kernel lên user-space qua `libpcap`).
  - Với ARP (42 byte: 14B Ethernet + 28B ARP), sensor đọc `src_ip` (`frame[28:32]`), `src_mac` (`frame[22:28]`), `dst_mac` (`frame[:6]`) và `arp_opcode`.
- **Điểm mù tự nhiên của Sniffer M1 trước S2 hai chiều:**
  - Bộ lọc BPF của `lan_packets.py` là `arp and (arp src host <M2> or arp src host <M3>) and arp dst host <M1>`.
  - Hơn nữa, trong mạng chuyển mạch (switched LAN / Wi-Fi unicast), gói ARP giả thứ 2 mà M2 gửi trực tiếp tới `MAC_M3` sẽ **không bao giờ đi tới card mạng của M1**. Vì vậy, sensor đặt tại M1 chỉ phát hiện được nhánh đầu độc nhắm vào M1, không thấy nhánh nhắm vào M3 — đúng với thách thức thực tế của **Host-based Sensor** so với **Switch SPAN / Port Mirroring (TAP)** trong hệ thống IDS doanh nghiệp!
- **Luật `L1-ARP-001` ([detection-rules.ts](../../god-view/backend/src/detection-rules.ts)):**
  - `ingestCapturedPacket()`: phát hiện ARP Reply có `src_mac != expectedMacByIp[src_ip]` (khi `src_ip` không phải M2), sinh hit kèm metadata cực kỳ quan trọng: `arp_mac_mismatch: true`, `spoofed_ip`, `observed_mac`, `expected_mac`.
  - `evaluateHostTelemetry()`: sinh hit khi `arp_table` có entry `spoofed: true` (gán `src_ip` về IP Attacker đã cấu hình).
  - `evaluateAttackEvent()`: ánh xạ sự kiện S2 từ Attacker sang luật `L1-ARP-001` (nên một cảnh báo trên UI có thể đến từ stream của M2 ngay cả khi M1 chưa hề bị đổi cache).

---

## 15. Auto-Mitigation & Bài học SOC/SIEM thực tế: Tránh bẫy "Tự khóa chính mình" (Self-DoS)

Khi có rule hit, `processRuleHitsWithAutoMitigation()` gọi `handleRuleHitAutoMitigation()` trong [defense.ts](../../god-view/backend/src/defense.ts):
1. Nếu `Auto-Mitigation` tắt: không tự động can thiệp.
2. Nếu `Auto-Enable Shield` bật và luật thuộc `L1_NETWORK` (hoặc có `arp_mac_mismatch`): tự động gọi `setLayerAndSync('l1', true)` để bật Khiên L1 (ghim Static ARP trên M1).
3. Nếu `Auto-Block IP` bật: bình thường sẽ chặn `hit.src_ip` trên cả L1 và L3 (`enforcement: 'BOTH'`), **TRỪ trường hợp `arp_mac_mismatch === true`**!

**Tại sao code cố tình bỏ qua Auto-Block IP khi `arp_mac_mismatch === true`?**
Trong `defense.ts`:
```ts
const shouldBlock = this.autoBlockIpEnabled && !isArpMacMismatch;
// Nếu isArpMacMismatch:
// mitigation_strategy: 'STATIC_ARP_SHIELD_L1'
// ip_block_skipped_reason: 'arp_spoofed_victim_ip'
```

> **Liên hệ kỹ thuật SOC/IPS thực tế — Tấn công Spoofed-Source Self-DoS:**
> Trong gói ARP giả bắn vào M1, trường `src_ip` (`psrc`) là **IP của M3 (nạn nhân / trạm Monitor)**. Nếu một hệ thống IPS/SOAR viết ngây thơ cứ thấy cảnh báo là tự động thêm `src_ip` vào firewall `DROP`, kẻ tấn công chỉ cần giả mạo IP của Gateway, DNS server hoặc máy Quản trị (God-View M3) để **lừa chính tường lửa của nạn nhân tự khóa kết nối quản trị của mình**!
> Cách xử lý đúng chuẩn thực tế (và đúng như PBL4 đang làm) là: không ban IP bị mạo danh, mà kích hoạt biện pháp phòng thủ đúng tầng (**Static ARP** cho IP đó), đồng thời giữ **Monitor Whitelist** (`isWhitelisted`) làm lớp bảo vệ thứ hai.

*(Lưu ý phụ: các hit từ `evaluateHostTelemetry` hoặc `evaluateAttackEvent` không mang cờ `arp_mac_mismatch` và gán `src_ip = config.nodes.attacker` (M2), nên nhánh đó vẫn có thể kích hoạt chặn IP M2 nếu `Auto-Block IP` đang bật.)*

---

## 16. Bằng chứng nào đủ để kết luận trong báo cáo & bảo vệ?

| Khẳng định muốn chứng minh | Bằng chứng ĐỦ | Điều CHƯA ĐỦ |
| --- | --- | --- |
| Worker S2 đã phát ARP giả hai chiều | `send_calls_by_endpoint` (`target` & `client` > 0) + header ARP quan sát trên M1/M3 | Chỉ thấy trạng thái `RUNNING` |
| M1 thực sự bị đầu độc | `ip neigh show to 172.20.10.3` trên M1 đổi sang `MAC_M2` | Chỉ có event `ARP_REPLY_SENT` |
| M3 thực sự bị đầu độc | `arp -a 172.20.10.2` trên M3 đổi sang `MAC_M2` | Chỉ có `send_calls_by_endpoint.client > 0` |
| M2 đọc được HTTP hai chiều | Tab Loot có cả gói `client->target` (Request) và `target->client` (Response) đúng thời điểm thao tác | Chỉ thấy `COMPLETED` |
| Lưu lượng chuyển tiếp thành công đầu-cuối | Gói xuất hiện ở Loot M2 **và** trình duyệt M3 tải trang / nhận phản hồi thành công | Chỉ có `forwarding_path_verified = true` |
| Khiên L1 đã áp dụng thực sự trên M1 | `agent_synced = true` **và** M1 hiện `172.20.10.3 lladdr <MAC_M3> PERMANENT` | Chỉ thấy nút L1 màu xanh trên UI |
| Khiên L1 chặn được đổi ARP trên M1 | Có gói ARP giả bắn vào M1 trong phiên nhưng `ip neigh` trên M1 vẫn giữ nguyên `MAC_M3 PERMANENT` | Chỉ thấy nhãn `DROPPED`/`BLOCKED` trên God-View |
| Khôi phục sạch sau phiên | Cả `ip neigh` trên M1 và `arp -a` trên M3 đều trả về MAC thật; web chạy bình thường | Chỉ thấy `restore_send_calls_succeeded = 12` |

**Lưu ý quan trọng về cách UI God-View hiển thị bảng ARP ([server.ts](../../god-view/backend/src/server.ts)):**
Trong `applyHostArpTable()` và nhánh ingest gói ARP, khi cờ `defense.l1Network === true`, backend God-View sẽ chủ động gọi `restoreCleanArpTable()` để giữ hiển thị sạch trên dashboard. Điều này phản ánh trạng thái phòng thủ dự kiến của M1, **nhưng không đại diện cho bảng ARP trên Windows M3**. Vì vậy, luôn lấy kết quả đọc trực tiếp từ OS (`ip neigh` / `arp -a`) làm nguồn chân lý cuối cùng.

---

## 17. Quy trình 6 bước đọc và kiểm chứng một lượt demo chuẩn

1. **Kiểm tra baseline trước khi chạy:**
   - Trên Linux M1: `ip neigh show to 172.20.10.3` (xác nhận đúng `MAC_M3` và đang ở trạng thái động `REACHABLE`/`STALE`, **không** bị dính sẵn `PERMANENT` nếu đang demo pha Khiên TẮT).
   - Trên Windows M3: `arp -a 172.20.10.2` hoặc `netsh interface ipv4 show neighbors` (xác nhận đúng `MAC_M1`).
2. **Pha 1 — Khiên L1 TẮT, chạy S2 (`duration_sec=8..15`, `observe=1`):**
   - Trong lúc S2 chạy, dùng trình duyệt trên M3 đăng nhập / xem sản phẩm ElectroShop (HTTP).
   - Kiểm tra nhanh `ip neigh` trên M1 và `arp -a` trên M3 → thấy cả hai đầu đổi sang `MAC_M2`.
3. **Kiểm chứng Loot trên M2:**
   - Mở tab **Loot**, dùng **Smart Search** để lọc nhiễu telemetry, ví dụ: `-telemetry -port:4000` hoặc `method:post path:/api/auth` hoặc `dir:req`.
   - Bấm vào dòng Request (`POST /api/auth/login`) và Response (`HTTP/1.1 200 OK`) để mở **Modal JSON** chứng minh bắt được cả 2 chiều trên HTTP plaintext.
4. **Pha 2 — Bật Khiên L1 trên God-View:**
   - Xác nhận phản hồi toggle có `agent_synced: true` và trên M1 lệnh `ip neigh show to 172.20.10.3` chuyển sang `PERMANENT` với `MAC_M3`.
5. **Chạy lại S2 khi L1 BẬT:**
   - Trên God-View: quan sát `L1-ARP-001` ghi nhận gói ARP giả bị đánh dấu `DROPPED` bởi `L1_NETWORK`.
   - Trên M1: `ip neigh` giữ nguyên `MAC_M3 PERMANENT` (chiều Response M1 → M3 không đi qua M2 nữa).
   - Giải thích chủ động cho hội đồng về nhánh Windows M3 (nếu thấy vẫn còn gói Request chiều `client->target` lọt qua M2 do Windows chưa ghim Static ARP — đây là điểm cộng rất lớn về tính trung thực khoa học và hiểu biết kiến trúc!).
6. **Kiểm chứng khôi phục sau khi kết thúc hoặc bấm STOP:**
   - Kiểm tra `cleanup_pending: false`, `cleanup_errors: []`, `restore_send_calls_succeeded: 12` (hoặc 6 nếu dừng giữa hai endpoint).
   - Kiểm tra lại `ip neigh` trên M1 và `arp -a` trên M3 xác nhận cả hai đã về MAC gốc. Lưu ý: trạng thái `STALE` với **đúng MAC gốc** là bình thường sau khi nhả `PERMANENT`, không phải lỗi.

---

## 18. Những câu hỏi thường gặp khi bảo vệ đồ án (Q&A)

**1. ARP Spoofing có làm thay đổi địa chỉ IP của máy nạn nhân không?**
Không. IP của 3 máy giữ nguyên. S2 chỉ làm sai lệch bảng ánh xạ `IP → MAC` trong bộ nhớ cache của nạn nhân để bẻ lái các frame Ethernet tầng 2 đi qua M2.

**2. Tại sao trên M2 worker vẫn báo `COMPLETED` dù Khiên L1 đã bật?**
`COMPLETED` chỉ cho biết tiến trình worker trên M2 đã chạy hết thời gian `duration_sec` và dọn dẹp sạch, không bị crash hay bị dừng. Vì ARP là gói tin gửi đi không có cơ chế từ chối trả về cho người gửi, M2 vẫn gửi đủ gói; hiệu quả phòng thủ phải đánh giá bằng việc bảng ARP của M1 không bị đổi và Response không đi qua M2.

**3. Tại sao bật Khiên L1 rồi mà Wireshark / Sniffer trên M1 vẫn thấy gói ARP giả?**
Bắt gói (Sniffer/NIC nhận frame) xảy ra **trước** khi kernel quyết định có cập nhật bảng neighbor hay không. Static ARP (`PERMANENT`) ngăn kernel **cập nhật bảng ARP**, chứ không chặn sóng Wi-Fi hay frame Ethernet đi tới card mạng. Muốn không thấy frame tới M1 luôn thì phải chặn ngay tại cổng Switch bằng **DAI (Dynamic ARP Inspection)**.

**4. Tại sao bật Khiên L1 trên M1 rồi mà Tab Loot trên M2 vẫn có thể thấy một số HTTP Request chiều Client → Server?**
Vì S2 là **ARP hai chiều**, trong khi Khiên L1 hiện tại chỉ cài Defense Agent trên **Linux M1** (ghim M3 trên M1) chứ chưa ghim Static ARP cho M1 trên **Windows M3**. Do đó M1 được bảo vệ (Response đi thẳng về M3), nhưng M3 vẫn có thể bị đầu độc đẩy Request qua M2 (**Asymmetric MITM**).

**5. Tại sao trong `Forwarding.enable()` lại phải tắt `send_redirects = 0` trên M2?**
Vì M2 định tuyến gói đi vào và đi ra trên cùng một interface (`hairpin routing`). Theo RFC 792, Linux mặc định sẽ phát gói **ICMP Redirect (Type 5)** nhắc nạn nhân gửi thẳng không qua M2, làm vỡ MITM và để lộ dấu vết.

**6. Chặn IP Máy 2 (`BLOCK IP`) có tự bảo vệ được bảng ARP không?**
Không. Rule ban trong `lan_defense.py` là `iptables INPUT -p tcp --dports 22,18000 -j DROP`, chỉ chặn kết nối TCP tầng 4 tới cổng 22 và 18000, không lọc được frame ARP tầng 2. Việc bảo vệ bảng ARP do `Firewall.binding()` (Static ARP) đảm nhiệm.

**7. Nếu ElectroShop chạy HTTPS thay vì HTTP thì Tab Loot của M2 có đọc được mật khẩu không?**
Không. HTTPS dùng TLS (RFC 8446) mã hóa toàn bộ HTTP header và body end-to-end. M2 dù chặn được lưu lượng tầng 2 cũng chỉ thấy dữ liệu mã hóa (và `PacketObserver` hiện tại sẽ bỏ qua vì không khớp tiền tố HTTP plaintext). Đây là lý do thực tế luôn phải kết hợp phòng thủ nhiều lớp (L2 DAI/Static ARP + L7 HTTPS/HSTS).

**8. Không thấy gói nào trong Tab Loot có chắc chắn là Khiên L1 đã chặn thành công không?**
Chưa đủ kết luận. Loot rỗng có thể do: (a) trong lúc S2 chạy không có giao dịch HTTP nào giữa M1 và M3, (b) lưu lượng dùng HTTPS thay vì HTTP, (c) Wi-Fi bật AP Isolation, hoặc (d) `PacketObserver.start()` không mở được socket lắng nghe (`PacketObserver.start()` trả `false` nhưng `run()` vẫn tiếp tục chạy). Phải đối chiếu thêm `ip neigh` trên M1 và `arp -a` trên M3.

**9. Tại sao ngoài thực tế doanh nghiệp ít dùng Static ARP thủ công cho toàn mạng?**
Static ARP khó bảo trì khi có hàng trăm/nghìn thiết bị dùng DHCP động và thay đổi card mạng. Thực tế doanh nghiệp triển khai **DHCP Snooping + DAI (Dynamic ARP Inspection)** và **802.1X** trực tiếp trên Switch quản lý, kết hợp mã hóa đầu-cuối (TLS/IPsec/WireGuard).

**10. Nếu kẻ tấn công giả mạo IP của God-View (M3) trong gói ARP, tại sao Auto-Mitigation không tự ban IP đó?**
Vì đó là bẫy **Spoofed-Source Self-DoS**: ban `src_ip` trong gói ARP giả sẽ tự khóa chính máy Monitor/Client hợp lệ. God-View nhận diện cờ `arp_mac_mismatch=true`, bỏ qua bước ban IP và tự động kích hoạt Khiên L1 Static ARP thay thế.

---

## 19. Bản đồ code để tự đọc tiếp

| File | Điểm bắt đầu nên đọc |
| --- | --- |
| [attacker/src/config.ts](../../attacker/src/config.ts) | Cấu hình `arp` (`S2_CLIENT_IP`, `S2_INTERFACE`, `S2_TARGET_MAC`, `S2_CLIENT_MAC`), cổng mặc định |
| [attacker/src/attacks/catalog.ts](../../attacker/src/attacks/catalog.ts) | Định nghĩa kịch bản `S2`, giới hạn tham số |
| [attacker/src/server.ts](../../attacker/src/server.ts) | API `/api/v1/runs`, `DELETE /api/v1/runs` (xóa lịch sử), xác thực Bearer token |
| [attacker/src/services/runs.ts](../../attacker/src/services/runs.ts) | `spawnHostRun()`, giao thức NDJSON, `stop()`, `clearHistory()` |
| [attacker/src/services/telemetry.ts](../../attacker/src/services/telemetry.ts) | Outbox gửi telemetry sang God-View, `clearHistory()` |
| [attacker/scripts/common.py](../../attacker/scripts/common.py) | `event()`, `result()`, `check_stop()`, `wait_stop()`, xử lý tín hiệu dừng |
| [attacker/scripts/arp_spoof.py](../../attacker/scripts/arp_spoof.py) | `interface_for()`, `discover()`, `Forwarding`, `PacketObserver`, `_summarize_http_packet()`, `run()`, `execute()` |
| [attacker/public/app.js](../../attacker/public/app.js) | `tokenizePacketQuery()`, `matchesPacketSearch()`, `collectS2Packets()`, `formatPacketPayload()`, `openPacketModal()`, `renderS2PacketLoot()`, `renderLoot()` |
| [integration/lan_defense.py](../../integration/lan_defense.py) | `Firewall.binding()`, `network_shield()`, `dispatch()`, `reset()`, `main()` |
| [integration/lan_scope.py](../../integration/lan_scope.py) | Xác minh 3 IP, subnet, interface và Monitor whitelist |
| [integration/host_agent.py](../../integration/host_agent.py) | `neighbors()` (đọc `/proc/net/arp`), `collect()` |
| [integration/lan_agent.py](../../integration/lan_agent.py) | Vòng lặp gửi host telemetry LAN trên M1 |
| [integration/lan_packets.py](../../integration/lan_packets.py) | `SNAPLEN = 48`, `capture_filter()`, `event()` |
| [god-view/backend/src/detection-rules.ts](../../god-view/backend/src/detection-rules.ts) | Luật `L1-ARP-001`, `ingestCapturedPacket()`, `evaluateHostTelemetry()`, `evaluateAttackEvent()` |
| [god-view/backend/src/defense.ts](../../god-view/backend/src/defense.ts) | `setLayerAndSync()`, `handleRuleHitAutoMitigation()` (nhánh `arp_mac_mismatch`), `blockIp()` |
| [god-view/backend/src/server.ts](../../god-view/backend/src/server.ts) | `/api/defense/toggle`, `/api/telemetry/host`, `/api/telemetry/packets`, `applyHostArpTable()`, `restoreCleanArpTable()` |

*(Lưu ý: một số comment cũ trong God-View có thể nhắc tới script shell `l1-enable.sh` / `l1-disable.sh`; trong triển khai LAN 3 máy thực tế hiện tại, endpoint `:18080` do [integration/lan_defense.py](../../integration/lan_defense.py) xử lý trực tiếp bằng `iptables` và `ip neigh`.)*

---

## 20. Mức đối chiếu & Phạm vi kiểm chứng

Tài liệu được rà soát và cập nhật trực tiếp theo mã nguồn nhánh `develop-2`, commit `4bc7502` (28/12/2026), cùng các bộ kiểm thử tự động hiện có trong repository:
- [integration/test_lan_services.py](../../integration/test_lan_services.py) (**24 test**): parser gói tin `lan_packets`, kiểm tra phạm vi `lan_scope`, rule `iptables`, rollback khi lỗi và quyền sở hữu Static ARP của `Firewall.binding()`.
- [attacker/tests/test_arp_spoof.py](../../attacker/tests/test_arp_spoof.py) (**9 test**): hai rule `Forwarding` và rollback `sysctl`, kiểm tra trường frame ARP hai chiều, dừng (`STOP`) giữa hai endpoint, lỗi gửi riêng Client, lỗi khôi phục từng phía, `discover()` phát hiện xung đột MAC, `PacketObserver` bắt toàn bộ HTTP không cắt ở mốc 40 gói và ghép payload đa TCP segment.
- [attacker/tests/loot-search.test.ts](../../attacker/tests/loot-search.test.ts) (**4 test**): kiểm thử Smart Search đa từ khóa, toán tử cấu trúc (`method:`, `status:`, `dir:`, `port:`, `path:`, `body:`, `seq:`), phủ định (`-telemetry`, `-port:4000`) và `formatPacketPayload()` tự động format JSON body.

Các bộ test trên dùng mock mạng/socket và kiểm chứng logic code offline — **không thay thế** bước kiểm chứng trực tiếp bảng ARP và lưu lượng HTTP trên 3 máy LAN thật trước giờ demo.
