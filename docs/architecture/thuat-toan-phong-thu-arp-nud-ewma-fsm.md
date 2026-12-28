# Giải thích Thuật toán Phòng thủ ARP Nâng cao: NUD-Aware Adaptive ARP Defense (Continuous-Time EWMA + FSM)

> **Tài liệu kỹ thuật & ôn tập bảo vệ đồ án PBL4**
> - **Tên thuật toán đề xuất:** *NUD-Aware Adaptive ARP Defense using Continuous-Time EWMA and Finite State Machine* (Phiên bản **V3**).
> - **Phạm vi triển khai:** Phòng thủ tập trung phía máy chủ (**Server-centric**) trên **Máy 1 (Linux Target Server)**, đồng bộ trạng thái về **God-View SIEM (Máy 3)**.
> - **Mã nguồn cốt lõi:** [`integration/arp_defense_engine.py`](../../integration/arp_defense_engine.py), [`integration/lan_defense.py`](../../integration/lan_defense.py), [`integration/lan_packets.py`](../../integration/lan_packets.py), [`integration/benchmark_arp_defense.py`](../../integration/benchmark_arp_defense.py).
> - **Dữ liệu thực nghiệm thực đo:** [`docs/reports/arp-benchmark/benchmark_report.md`](../reports/arp-benchmark/benchmark_report.md).

---

## 1. Bối cảnh, Giới hạn Phạm vi và Lộ trình 3 Phiên bản (V1 → V2 → V3)

### 1.1. Tại sao cần nâng cấp từ Static ARP Binding?
Trong kiến trúc phòng thủ L1 ban đầu của PBL4, Máy 1 chống tấn công **S2 (ARP Spoofing / MITM)** bằng cơ chế **Static ARP Binding** (`ip neigh replace ... nud permanent`) bật/tắt thủ công. Cơ chế này có ưu điểm là chặn đứng việc ghi đè Neighbor Cache ngay trong Linux Kernel khi đã bật sẵn, nhưng bộc lộ 4 hạn chế lớn trong vận hành thực tế:
1. **Nhị phân và cứng nhắc:** Chỉ kiểm tra `MAC != --monitor-mac`; không phân biệt được nhiễu mạng hợp lệ (ví dụ Gratuitous ARP theo RFC 5227), hành vi bất thường tinh vi (`eth_src != arp_hwsrc`), hay tấn công kéo dài.
2. **Không tự phản ứng và không có vòng đời:** Khi L1 đang tắt mà S2 đánh vào, hệ thống không tự kích hoạt bảo vệ tạm thời có thời hạn (*lease*) và cũng không tự hồi phục về trạng thái động (`STALE`) khi cuộc tấn công chấm dứt.
3. **Thiếu phục hồi sau sự cố (Crash Recovery):** Nếu tiến trình Defense Agent bị crash (`SIGKILL`/OOM) trong lúc đang ghim `PERMANENT`, entry tĩnh có thể bị bỏ quên vĩnh viễn hoặc bị nhận nhầm quyền sở hữu khi khởi động lại.
4. **Mù ngữ cảnh phía Client:** Khi cache của M1 đã được bảo vệ sạch (`PERMANENT`), quản trị viên vẫn cần biết luồng gói ARP giả mạo vẫn đang bắn trên LAN — báo hiệu nguy cơ **Asymmetric MITM** phía Client.

### 1.2. Giới hạn phạm vi: Asymmetric MITM
Giao thức ARP (RFC 826) không có xác thực ở tầng L2. Với kiến trúc **Server-centric** (không cài Agent lên máy Windows Client):
- Máy 1 chỉ có thể bảo vệ **Neighbor Cache của chính Máy 1** (ngăn chiều `Server → Attacker → Client`).
- Máy 1 **không thể trực tiếp kiểm tra hay khóa ARP Cache trên Windows Client** (chiều `Client → Attacker → Server`). Do đó **Asymmetric MITM** là giới hạn vật lý của phòng thủ phía Server.
- **Hướng xử lý vận hành (ngoài phạm vi code Server):** Khi Máy 1 ghi nhận bằng chứng tấn công ARP trên mạng LAN, hệ thống nâng `Client Risk Assessment` sang mức cảnh báo thận trọng (`ELEVATED` / `POSSIBLE_MITM`) và khuyến nghị vận hành gửi cảnh báo tới tài khoản người dùng (ví dụ qua email) để khách hàng cảnh giác, không gửi thông tin nhạy cảm hoặc đổi mạng.

### 1.3. Ba phiên bản đưa vào thực nghiệm đối chứng

| Phiên bản | Thành phần chính | Vai trò trong thực nghiệm |
| :--- | :--- | :--- |
| **V1 (Baseline)** | Static ARP Binding truyền thống (`--monitor-mac`, so khớp cứng `MAC != monitor_mac`, bật/tắt thủ công) | Làm mốc đối chiếu cơ bản (*baseline*). |
| **V2 (Intermediate)** | **NUD-Aware 6-State FSM** + **Verified Binding** (`--monitor-mac`, `mac_verified`, `pinned`) + **Lease Management & Crash Recovery** | Đánh giá riêng đóng góp của FSM 6 trạng thái, ngữ cảnh Linux NUD và cơ chế tự bảo vệ có lease. |
| **V3 (Đề xuất chính)** | Toàn bộ **V2** + **Continuous-Time EWMA chuẩn hóa** ($\alpha(\Delta t) = 1 - e^{-\Delta t / \tau}$) | Giải quyết nhiễu đơn lẻ/burst vô hại (giảm FPR về `0.0000`), định lượng cường độ bất thường liên tục $E_k \in [0, 1]$, điều tiết quá trình hồi phục `PROTECTED → RECOVERY` và cập nhật `Client Risk`. |

### 1.4. Năm nguyên tắc thiết kế bất biến (Design Invariants)
1. **Phân tách tuyệt đối 3 khái niệm:** Tính xác thực (*Authenticity*), Khả năng liên lạc (*Reachability*), và Mức độ bất thường (*Anomaly Level*) là 3 đại lượng độc lập.
2. **EWMA không bao giờ tự xác thực MAC mới:** Điểm $E_k$ chỉ đo mức độ bất thường, tuyệt đối không dùng để thay đổi `verified_mac`.
3. **Hard Policy vượt qua độ trễ của EWMA:** Mọi xung đột trực tiếp với `verified_mac` đều đẩy FSM sang `CONFLICT` ngay lập tức, không chờ EWMA tích lũy.
4. **Độc lập hoàn toàn với Attacker Controller:** Thuật toán phát hiện **chỉ** nhận dữ liệu từ NIC của Máy 1 (`lan_packets.py`) và Linux Kernel NUD (`ip -j -s neigh`), tuyệt đối không đọc trạng thái từ `/api/events/attack`.
5. **Chống Self-DoS & tôn trọng cấu hình Admin:** Bảo toàn `--monitor-mac`, `mac_verified`, `pinned`, không tự ghim khi chưa xác minh baseline, không ghi đè hoặc gỡ `ADMIN_STATIC`, và luôn rollback về `STALE` thay vì `FLUSH`.

---

## 2. Phân tách 3 Khái niệm Nền tảng & Vai trò của Linux NUD

Một sai lầm phổ biến khi thiết kế hệ thống phòng thủ ARP là gom chung "thiết bị vừa trả lời ARP" thành "thiết bị chính chủ", hoặc thấy "lâu không có gói ARP" liền suy ra "thiết bị đã offline". Thuật toán mới tách bạch 3 chiều thông tin:

| Khái niệm | Câu hỏi cần trả lời | Nguồn dữ liệu trên Máy 1 | Sai lầm cần tránh |
| :--- | :--- | :--- | :--- |
| **Authenticity** *(Tính xác thực)* | MAC này có đúng là chủ thể hợp pháp của IP Máy 3 không? | Trust Anchor độc lập `--monitor-mac` đã được xác minh qua baseline (`mac_verified = True`) hoặc `ADMIN_STATIC` khớp MAC. | Không dùng `Solicited ARP Reply` hay trạng thái `REACHABLE` để tự phong MAC mới là chính chủ (vì ARP không có chữ ký mật mã). |
| **Reachability / Liveness** *(Khả năng liên lạc)* | Kernel Linux đánh giá kết nối L2/L3 gần đây thế nào? | Bảng Neighbor NUD đọc trực tiếp từ kernel: `ip -j -s neigh show to <ip> dev <iface>` (`REACHABLE`, `STALE`, `DELAY`, `PROBE`, `FAILED`, `PERMANENT`). | Không coi `FAILED` là bằng chứng chắc chắn thiết bị đã rời mạng (có thể do rớt gói thoáng qua/chặn ARP) nên **không xóa `verified_mac`** khi gặp `FAILED`. |
| **Anomaly Level** *(Mức độ bất thường)* | Hành vi ARP trên LAN gần đây có xu hướng đáng ngờ ở mức nào? | Continuous-Time EWMA $E_k \in [0, 1]$ (ở V3) kết hợp bộ phân loại tín hiệu ARP/NUD. | Không dùng $E_k$ thấp để chấp nhận MAC mới; không dùng $E_k$ cao để khẳng định 100% Client đã bị MITM. |

### Vì sao cần hiểu cơ chế NUD của Linux (RFC 4861 / Linux Neighbor Subsystem)?
Trong nhân Linux, giao thức tầng trên như **TCP** có cơ chế **Forward Progress Confirmation** (`dst_confirm_neigh()`): mỗi khi Máy 1 nhận được `TCP ACK` hợp lệ từ Máy 3, kernel tự động gia hạn trạng thái NUD là **`REACHABLE`** mà **không cần gửi thêm gói ARP Request nào trong nhiều phút**.
- Nhờ đọc trực tiếp `ip -j -s neigh`, V2 và V3 biết rằng Máy 3 vẫn đang `REACHABLE` bình thường dù không có gói ARP nào.
- Khi đang `REACHABLE` hoặc `PERMANENT` mà xuất hiện gói ARP Reply mang MAC lạ, đó là tín hiệu mâu thuẫn nghiêm trọng nhất (`MAC_CONFLICT_REACHABLE`, trọng số `1.00`), nặng hơn so với khi entry đang `STALE`/`DELAY`/`PROBE`/`FAILED` (`MAC_CONFLICT_NEW`, trọng số `0.85`).

---

## 3. Cơ sở Toán học: Từ Công thức Cũ đến Continuous-Time EWMA Chuẩn hóa

### 3.1. Phân tích & Chứng minh hạn chế của công thức cũ (`EWMA + Time Decay`)

Trong thiết kế sơ khai ban đầu, một ý tưởng thường gặp là tính điểm tin cậy bằng công thức ghép EWMA rời rạc với suy giảm theo thời gian:
$$T_k = \alpha s_k + (1 - \alpha) e^{-\lambda \Delta t} T_{k-1}, \qquad \alpha \in (0, 1),\; \lambda > 0$$

**Chứng minh tính hội tụ và lỗi toán học:**
Giả sử đầu vào bằng chứng không đổi $s_k = s$ và khoảng thời gian giữa các sự kiện đều nhau $\Delta t_k = \Delta t > 0$. Đặt $r = (1 - \alpha) e^{-\lambda \Delta t}$. Vì $0 < 1 - \alpha < 1$ và $0 < e^{-\lambda \Delta t} < 1$, ta có $r \in (0, 1)$. Khai triển truy hồi:
$$T_k = \alpha s \sum_{i=0}^{k-1} r^i + r^k T_0 = \alpha s \frac{1 - r^k}{1 - r} + r^k T_0$$

Khi $k \to \infty$, vì $r^k \to 0$, chuỗi hội tụ về điểm cân bằng:
$$T^* = \lim_{k \to \infty} T_k = \frac{\alpha s}{1 - (1 - \alpha) e^{-\lambda \Delta t}}$$

Nhận xét quan trọng:
1. **Tổng trọng số nhỏ hơn 1:** $\alpha + (1 - \alpha) e^{-\lambda \Delta t} < 1 \implies 1 - (1 - \alpha) e^{-\lambda \Delta t} > \alpha$, do đó:
   $$T^* < s \quad (\text{với mọi } s > 0, \lambda > 0, \Delta t > 0)$$
   Điểm cân bằng **không bao giờ đạt được $s$** như EWMA chuẩn! Ví dụ với $\alpha = 0.3, \lambda = 0.002, \Delta t = 120\,\text{s}, s = 1.0$:
   $$r = 0.7 \times e^{-0.24} \approx 0.5506 \implies T^* = \frac{0.3}{1 - 0.5506} \approx 0.668 \ll 0.95$$
2. **Hiệu ứng suy giảm kép (Double Exponential Decay):** Phần lịch sử $T_0$ bị nhân đồng thời bởi cả $(1-\alpha)^k$ lẫn $e^{-\lambda (t_k - t_0)}$.
3. **Xung đột với Linux NUD:** Vì Linux giữ `REACHABLE` bằng TCP ACK (không có ARP trong thời gian dài), $\Delta t$ lớn khiến $T_k$ của một máy hoàn toàn bình thường tự tụt xuống dưới ngưỡng tin cậy và gây cảnh báo giả.

---

### 3.2. Công thức Continuous-Time EWMA chuẩn hóa trong V3

Để khắc phục triệt để 3 nhược điểm trên, V3 chuyển từ việc chấm "điểm tin cậy bị suy giảm" sang chấm **điểm bất thường (Anomaly Score $E_k \in [0, 1]$)** bằng **Continuous-Time EWMA chuẩn hóa** đánh giá trên từng cửa sổ thời gian $(t_{k-1}, t_k]$ do vòng lặp tick định kỳ ($\Delta t_{\text{tick}} = 1.0\,\text{s}$) dẫn động bằng đồng hồ đơn điệu `time.monotonic()`:

$$\Delta t_k = \max(0,\; t_k - t_{k-1})$$

$$\Delta t_{\text{eff}} = \begin{cases} \min\!\big(\Delta t_k,\; \max(2\,\Delta t_{\text{tick}},\; 2.0)\big) & \text{nếu } X_k > 0 \\ \Delta t_k & \text{nếu } X_k = 0 \end{cases}$$

$$\alpha(\Delta t_{\text{eff}}) = 1 - e^{-\Delta t_{\text{eff}} / \tau}, \qquad \tau > 0$$

$$E_k = \alpha(\Delta t_{\text{eff}})\, X_k + \big(1 - \alpha(\Delta t_{\text{eff}})\big)\, E_{k-1}, \qquad E_0 = 0$$

**Tại sao công thức này đúng cả về toán học lẫn hệ thống thực tế?**
1. **Bảo toàn tổng trọng số bằng 1:** $\alpha(\Delta t) + \big(1 - \alpha(\Delta t)\big) = 1$ với mọi $\Delta t \ge 0$.
   - Luôn bảo đảm $E_k \in [0, 1]$ (đóng trong khoảng đơn vị).
   - Khi đầu vào không đổi $X_k \equiv X$, điểm hội tụ chính xác $E^* = \lim_{k\to\infty} E_k = X$ — **triệt tiêu hoàn toàn suy giảm kép**.
2. **Bất biến với jitter lấy mẫu:** Nếu CPU bận khiến 1 tick bị trễ từ $1.0\text{s}$ thành $1.3\text{s}$, $\alpha(\Delta t)$ tự co giãn đúng theo thời gian vật lý thực đã trôi qua.
3. **Chặn nhảy vọt từ 1 gói nhiễu đơn lẻ:** Khi $X_k > 0$, giới hạn $\Delta t_{\text{eff}} \le 2.0\text{s}$ ngăn việc một tick bị stall lâu biến 1 gói nhiễu đơn lẻ thành bước nhảy $\alpha \approx 1$.
4. **Hồi phục mượt khi tấn công dừng:** Khi mạng yên tĩnh trở lại ($X_k = 0$), công thức rút gọn thành $E_k = e^{-\Delta t_k / \tau} E_{k-1}$, kéo $E_k$ giảm theo hàm mũ trơn về $0$ mà không cần đặt lại thủ công.
5. **Miễn nhiễm với trường hợp TCP ACK không phát ARP:** Không có gói ARP bất thường $\implies X_k = 0 \implies E_k = 0$ (mạng sạch), hoàn toàn khác lỗi tụt Trust Score của công thức cũ.

---

### 3.3. Định nghĩa đầu vào $X_k \in [0, 1]$ và Chuẩn hóa tín hiệu

Trong mỗi cửa sổ quan sát $W_k = (t_{k-1}, t_k]$, mọi sự kiện ARP thu trực tiếp trên NIC của Máy 1 và kiểm tra NUD từ kernel được ánh xạ thành trọng số mức độ nghiêm trọng $x(e) \in [0, 1]$ (định nghĩa trong [`integration/arp_defense_engine.py`](../../integration/arp_defense_engine.py#L51-L58)):

| Tín hiệu (`signal`) | Điều kiện quan sát thực tế trên Máy 1 | Trọng số $x(e)$ | Hard Conflict? | Ý nghĩa bảo mật |
| :--- | :--- | :---: | :---: | :--- |
| `NORMAL` | ARP Request từ M1 hoặc Solicited Reply khớp `verified_mac` và khớp `eth_src == arp_hwsrc` | `0.00` | Không | Lưu lượng ARP hợp lệ |
| `UNSOLICITED_SAME_MAC` | Unsolicited ARP Reply (không có Request pending trong `2.0s` gần nhất) nhưng vẫn giữ nguyên `verified_mac` | `0.15` | Không | Gratuitous ARP hợp lệ (RFC 5227) hoặc nhiễu nhẹ |
| `HDR_MISMATCH` | Header Ethernet `eth_src != arp_hwsrc` trên frame ARP liên quan IP giám sát | `0.70` | Không | Dị biệt khung L2/ARP (dấu hiệu giả mạo hoặc probe bất thường) |
| `MAC_CONFLICT_NEW` | `arp_hwsrc != verified_mac` khi NUD đang `STALE` / `DELAY` / `PROBE` / `FAILED` / `NONE` | `0.85` | **Có** | Xung đột trực tiếp với MAC tin cậy |
| `MAC_CONFLICT_REACHABLE` | `arp_hwsrc != verified_mac` trong khi NUD đang `REACHABLE` hoặc `PERMANENT` | `1.00` | **Có** | Mâu thuẫn nghiêm trọng nhất (đang liên lạc ổn định bỗng bị đổi MAC) |
| `DUAL_REPLY_RACE` | Nhận $\ge 2$ ARP Reply mang MAC khác nhau cho cùng 1 ARP Request mà M1 vừa gửi (`request_ttl = 2.0s`) | `1.00` | **Có** | Bằng chứng *race-condition* điển hình của ARP Spoofing |
| `KERNEL_CACHE_POISONED` | Đọc `ip -j -s neigh` thấy `lladdr != verified_mac` trong kernel | `1.00` | **Có** | Bằng chứng đầu độc trực tiếp cấp hệ điều hành |

**Công thức tổng hợp cửa sổ $W_k$ thành $X_k \in [0, 1]$:**
$$X_k = \begin{cases} 0 & \text{nếu } n_{\text{anom}}(W_k) = 0 \\ \min\!\Big(1.0,\; \max_{e \in W_k} x(e) + \gamma \cdot \ln\big(1 + n_{\text{anom}}(W_k) - 1\big)\Big) & \text{nếu } n_{\text{anom}}(W_k) \ge 1 \end{cases}$$

Trong đó:
- $n_{\text{anom}}(W_k)$ là số sự kiện có $x(e) > 0$ xảy ra trong cửa sổ $W_k$.
- $\gamma = 0.15$ (`burst_gamma`): hệ số khuếch đại logarit cho hiện tượng bắn dồn (*burst*). Dùng hàm $\ln(\cdot)$ để tốc độ tăng bão hòa có kiểm soát, phân biệt rõ 1 gói rời rạc với đợt flood 20 gói/s mà vẫn giữ chặt $X_k \in [0, 1]$.

---

### 3.4. Phân tầng ngưỡng và Cơ sở chọn bộ tham số mặc định

Bộ tham số mặc định trong [`EwmaConfig`](../../integration/arp_defense_engine.py#L77-L90):
- $\Delta t_{\text{tick}} = 1.0\,\text{s}$
- $\tau = 6.0\,\text{s}$ (tương đương $\alpha(1.0\,\text{s}) = 1 - e^{-1/6} \approx 0.1535$)
- $\theta_{\text{clear}} = 0.10$, $\theta_{\text{warn}} = 0.25$, $\theta_{\text{high}} = 0.50$, $\gamma = 0.15$

**Ý nghĩa 4 vùng giá trị của $E_k$:**
1. **$E_k < 0.10$ (`NORMAL` / Calm):** Mức nền sạch; cho phép FSM thoát khỏi `SUSPICIOUS` hoặc `PROTECTED`/`RECOVERY`.
2. **$0.10 \le E_k < 0.25$ (Vùng trễ — *Hysteresis Band*):** Không kích hoạt cảnh báo mới nhưng cũng chưa cho hạ trạng thái bảo vệ ngay, giúp chống hiện tượng dao động bật/tắt liên tục (*state flapping*).
3. **$0.25 \le E_k < 0.50$ (`ELEVATED`):** Xu hướng bất thường rõ rệt → đẩy FSM sang `SUSPICIOUS`, nâng `Client Risk = ELEVATED`, hoặc gia hạn lease nếu đang `PROTECTED`.
4. **$E_k \ge 0.50$ (`HIGH`):** Tấn công/bất thường cường độ cao → duy trì `PROTECTED`, gia hạn lease, đặt `Client Risk = POSSIBLE_MITM`.

**Kiểm chứng bằng tính toán trực tiếp:**
- **Nhiễu GARP vô hại (3 gói liên tiếp mỗi giây, mỗi gói $x = 0.15$):**
  - $E_1 = 0.1535 \times 0.15 = 0.0230$
  - $E_2 = 0.1535 \times 0.15 + 0.8465 \times 0.0230 = 0.0425$
  - $E_3 = 0.1535 \times 0.15 + 0.8465 \times 0.0425 = 0.0590 \ll \theta_{\text{warn}} = 0.25$ → **Không bao giờ gây báo giả!**
- **Tấn công S2 chu kỳ 2s (mỗi 2s có 1 tick $X = 1.0$, xen kẽ 1 tick $X = 0.0$):**
  - Sau 3 gói (~5s): $E_k$ vượt nhanh qua $\theta_{\text{warn}} = 0.25$ và tiến tới đỉnh $\approx 0.5039 \ge \theta_{\text{high}}$.
- **Thời gian suy giảm sau khi tấn công dừng ($E_{\text{peak}} \approx 0.50$):**
  - Cần $t = \tau \ln(0.50 / 0.10) = 6 \ln(5) \approx 9.66\,\text{s}$ để $E_k$ hạ xuống dưới $\theta_{\text{clear}} = 0.10$, kết hợp với lease và cửa sổ hồi phục đảm bảo mạng thực sự sạch mới trả về trạng thái động.

---

## 4. Thiết kế Máy Trạng thái Hữu hạn (FSM 6 Trạng thái) & Hard Policy

### 4.1. Sơ đồ chuyển trạng thái

```mermaid
stateDiagram-v2
    [*] --> UNKNOWN

    UNKNOWN --> VERIFIED : NUD khớp --monitor-mac (mac_verified = true)
    UNKNOWN --> CONFLICT : Hard Conflict (MAC lệch --monitor-mac)
    UNKNOWN --> SUSPICIOUS : HDR_MISMATCH hoặc (V3) E_k >= theta_warn

    VERIFIED --> SUSPICIOUS : HDR_MISMATCH / (V2) GARP burst / (V3) E_k >= theta_warn
    VERIFIED --> CONFLICT : Hard Conflict (ARP/NUD MAC != verified_mac hoặc dual-reply)
    VERIFIED --> PROTECTED : Admin bật Khiên L1 chủ động

    SUSPICIOUS --> VERIFIED : Hết T_calm (10s), không conflict, (V3) E_k < theta_clear
    SUSPICIOUS --> CONFLICT : Xuất hiện Hard Conflict

    CONFLICT --> PROTECTED : mac_verified = true & (auto_protect hoặc L1 ON) & không đụng ADMIN_STATIC
    CONFLICT --> CONFLICT : mac_verified = false hoặc đụng ADMIN_STATIC (chỉ cảnh báo)

    PROTECTED --> PROTECTED : Còn conflict hoặc (V3) E_k >= theta_warn -> gia hạn Sliding Lease
    PROTECTED --> RECOVERY : Hết Lease (& V3: E_k < theta_clear) hoặc Admin tắt L1

    RECOVERY --> VERIFIED : Hết T_recovery (10s), NUD khớp verified_mac, (V3) E_k < theta_clear
    RECOVERY --> CONFLICT : Tái xuất hiện Hard Conflict
```

### 4.2. Bảng chuyển trạng thái chi tiết

| Trạng thái hiện tại | Điều kiện chuyển (Event & Guard) | Trạng thái kế tiếp | Hành động hệ thống (Actions) |
| :--- | :--- | :--- | :--- |
| `UNKNOWN` | NUD có `lladdr == monitor_mac` và state thuộc `{REACHABLE, STALE, DELAY, PROBE, PERMANENT}` | `VERIFIED` | Đặt `mac_verified = True`, `verified_mac = monitor_mac`. Nếu kernel sẵn `PERMANENT` thì ghi nhận `ownership = ADMIN_STATIC` (`pinned = False`). |
| `UNKNOWN` | Gặp **Hard Conflict** (NUD hoặc ARP có MAC khác `monitor_mac`) | `CONFLICT` | **Không tự ghim** vì `mac_verified == False` (tránh Self-DoS); nâng `Client Risk = POSSIBLE_MITM`, phát cảnh báo. |
| `UNKNOWN` | Gặp `HDR_MISMATCH`, (V2) burst unsolicited $\ge 3$ trong `6s`, hoặc (V3) $E_k \ge \theta_{\text{warn}}$ | `SUSPICIOUS` | Đặt `Client Risk = ELEVATED`, giữ nguyên bảng ARP kernel. |
| `VERIFIED` | **Hard Conflict:** `MAC_CONFLICT_NEW`, `MAC_CONFLICT_REACHABLE`, `DUAL_REPLY_RACE`, hoặc `KERNEL_CACHE_POISONED` | `CONFLICT` | Đi thẳng vào nhánh **Hard Policy** ngay lập tức (không đợi EWMA), đặt `Client Risk = POSSIBLE_MITM`. |
| `VERIFIED` | Bất thường phụ không đổi MAC (`HDR_MISMATCH`, hoặc V2 GARP burst, hoặc V3 $E_k \ge \theta_{\text{warn}}$) | `SUSPICIOUS` | Đặt `Client Risk = ELEVATED`, không đổi `verified_mac`, không tự ghim. |
| `VERIFIED` | Admin bật Khiên L1 (`POST /api/defense/l1 {enabled: true}`) | `PROTECTED` | Thực thi `ip neigh replace ... nud permanent`, `ownership = AGENT_MANUAL` (trừ khi đã là `ADMIN_STATIC`), lưu `leases.json`. |
| `SUSPICIOUS` | Xuất hiện **Hard Conflict** | `CONFLICT` | Chuyển ngay sang xử lý xung đột cứng. |
| `SUSPICIOUS` | Đủ $T_{\text{calm}} = 10\text{s}$ không có bất thường mới và (ở V3) $E_k < \theta_{\text{clear}}$ | `VERIFIED` *(hoặc `UNKNOWN`)* | Xóa cờ nghi ngờ, hạ `Client Risk = NONE`. |
| `CONFLICT` | `mac_verified == True`, không có xung đột `ADMIN_STATIC`, và (`auto_protect == True` hoặc `manual_shield_enabled == True`) | `PROTECTED` | Ghim `ip neigh replace <ip> lladdr <verified_mac> dev <iface> nud permanent`; cấp `AGENT_LEASE` (TTL `60s`) hoặc `AGENT_MANUAL`; lưu atomic `leases.json`. |
| `CONFLICT` | `mac_verified == False` **hoặc** đụng `ADMIN_STATIC` khác MAC **hoặc** `auto_protect == False` và L1 tắt | `CONFLICT` | **Chỉ cảnh báo (`ALERT_ONLY`)**, không tự động can thiệp bảng ARP kernel. |
| `PROTECTED` | Còn Hard Conflict hoặc (V3) $E_k \ge \theta_{\text{warn}}$ | `PROTECTED` | Nếu là `AGENT_LEASE`: **Sliding Lease** — gia hạn `expires = now + 60s` và cập nhật `leases.json`; giữ `Client Risk = POSSIBLE_MITM`. |
| `PROTECTED` | Hết TTL của `AGENT_LEASE` **và** (V3) $E_k < \theta_{\text{clear}}$; **hoặc** Admin tắt L1 | `RECOVERY` | Nếu `pinned == True`: rollback `ip neigh replace ... nud stale`, xóa lease khỏi `leases.json`. Nếu `ADMIN_STATIC`: **không gỡ `PERMANENT`**. |
| `RECOVERY` | Đủ $T_{\text{recovery}} = 10\text{s}$, NUD khớp `verified_mac` (hoặc chưa lỗi) và (V3) $E_k < \theta_{\text{clear}}$ | `VERIFIED` | Hoàn tất hồi phục, hạ `Client Risk = NONE`. |
| `RECOVERY` | Tái xuất hiện **Hard Conflict** trong pha hồi phục | `CONFLICT` | Quay ngay về `CONFLICT` (và tái ghim `PROTECTED` nếu đang bật bảo vệ). |

### 4.3. Điểm khác biệt cốt lõi giữa V2 và V3 trong FSM
- Ở **V2 (không có EWMA):** Khi gặp 3 gói Gratuitous ARP vô hại trong 6 giây (`UNSOLICITED_SAME_MAC` burst theo RFC 5227), bộ đếm cứng `len(_unsolicited_timestamps) >= 3` lập tức đẩy V2 sang `SUSPICIOUS` → phát sinh **20 tick False Positive** trong benchmark (`T2_BENIGN_GARP_NOISE`).
- Ở **V3 (có Continuous-Time EWMA):**
  - Xung đột đổi MAC vẫn đi đường **Hard Policy** → độ trễ phát hiện `0 ms`, không hề bị chậm hơn V2.
  - Gói `UNSOLICITED_SAME_MAC` được đưa qua bộ lọc CT-EWMA (đỉnh chỉ `0.0591 << 0.25`) → **triệt tiêu hoàn toàn False Positive** (`FPR = 0.0000`).
  - Khi rời `PROTECTED` hoặc `RECOVERY`, V3 kiểm tra thêm điều kiện $E_k < \theta_{\text{clear}} = 0.10$, tránh mở khóa quá sớm khi nhiễu/tấn công chỉ mới tạm ngưng.

---

## 5. Quản lý Lease, Resource Ownership & Crash Recovery

### 5.1. Bốn mức quyền sở hữu tài nguyên (Resource Ownership)

| Ownership | `pinned` | Ai tạo ra? | Tự hết hạn? | Quy tắc bảo toàn |
| :--- | :---: | :--- | :---: | :--- |
| `DYNAMIC` | `False` | Linux Kernel (ARP động) | Theo NUD Linux | Trạng thái vận hành bình thường. |
| `ADMIN_STATIC` | `False` | Quản trị viên cài sẵn `PERMANENT` trước khi chạy Agent | **Không** | **Bất khả xâm phạm:** Agent không bao giờ tự hạ về `STALE` hoặc ghi đè bằng MAC khác. |
| `AGENT_MANUAL` | `True` | Admin nhấn bật Khiên L1 từ God-View hoặc CLI `--monitor-mac` | **Không** | Ưu tiên cao hơn `AGENT_LEASE`; chỉ gỡ khi Admin tắt L1 hoặc Reset. |
| `AGENT_LEASE` | `True` | FSM tự ghim khi vào `CONFLICT` (khi bật `--auto-protect`) | **Có** (`60s` sliding) | Tự gia hạn khi còn tấn công; tự rollback về `STALE` khi hết hạn và mạng sạch. |

### 5.2. Lưu trữ bền vững & Phục hồi sau Crash (`LeaseStore`)
Trong [`LeaseStore`](../../integration/arp_defense_engine.py#L180-L282):
- **Đường dẫn:** `/run/pbl4-lan-defense/leases.json` (tự fallback về `/tmp/pbl4-lan-defense-<uid>/leases.json` nếu không có quyền ghi `/run`, hoặc chỉ định bằng `--state-file`).
- **Ghi nguyên tử (Atomic Write):** Ghi ra file tạm `.json.tmp` → `flush()` → `os.fsync()` → `os.replace()`. Đảm bảo file không bao giờ bị hỏng nửa chừng nếu mất điện hoặc `SIGKILL`.
- **Gắn dấu định danh phiên boot (`boot_id`):** Đọc `/proc/sys/kernel/random/boot_id` của nhân Linux.

Khi `lan_defense.py` khởi động lại sau sự cố, hàm `reconcile_on_startup()` so khớp `leases.json` với bảng NUD thực tế trong kernel theo 5 nhánh:
1. `NONE`: Không có bản ghi lease cũ cho IP/interface này.
2. `STALE_REBOOT`: `boot_id` khác với phiên boot hiện tại (máy vừa reboot nên kernel ARP table đã sạch) → xóa bản ghi cũ.
3. `KERNEL_CLEARED`: Cùng `boot_id`, nhưng kernel không còn `PERMANENT` khớp MAC → dọn bản ghi cũ.
4. `EXPIRED_ROLLBACK`: Cùng `boot_id`, kernel vẫn còn `PERMANENT` của `AGENT_LEASE` nhưng đã quá `expires_at_wall` → tự động rollback kernel về `STALE` và đưa FSM sang `RECOVERY` (chống bỏ quên entry tĩnh vĩnh viễn).
5. `RESUME_ACTIVE`: Cùng `boot_id`, kernel vẫn `PERMANENT` và lease còn hạn (hoặc là `AGENT_MANUAL`) → nhận lại quyền sở hữu `PROTECTED` và tiếp tục đếm ngược phần thời gian còn lại (không bị nhận nhầm thành `ADMIN_STATIC`).

---

## 6. Kiến trúc Tích hợp trong PBL4 & Chế độ Chạy Thực tế

### 6.1. Luồng dữ liệu giữa Máy 1 và Máy 3

```mermaid
flowchart LR
    subgraph M1["Máy 1 — Target Server (Linux)"]
        NIC["NIC LAN"] --> PKT["lan_packets.py\n(SNAPLEN=48, tách eth_src\nvà arp_hwsrc, bắt cả ARP Req M1)"]
        NUD["Linux Kernel NUD\n(ip -j -s neigh)"] --> ENG
        PKT -->|"Loopback HTTP\nPOST /api/internal/arp-event"| ENG["arp_defense_engine.py\n(V1 / V2 / V3:\nFSM + CT-EWMA + LeaseStore)"]
        ENG -->|"ip neigh replace\n(PERMANENT / STALE)\n+ leases.json"| FW["lan_defense.py\n(Defense Agent :18080)"]
    end

    subgraph M3["Máy 3 — God-View SIEM (:4000)"]
        GV_BE["god-view/backend\nPOST /api/telemetry/arp-defense\n(Cô lập khỏi /api/events/attack)"]
        GV_UI["god-view/frontend\n#arp-cache-card:\nANOMALY | SERVER | CLIENT RISK"]
        GV_BE -->|"WebSocket\nNETWORK_STATE_UPDATE"| GV_UI
    end

    PKT -->|"POST /api/telemetry/packets"| GV_BE
    FW -->|"POST /api/telemetry/arp-defense"| GV_BE
    GV_BE -->|"POST /api/defense/l1"| FW
```

### 6.2. Ánh xạ mã nguồn các thành phần đã triển khai
- [`integration/arp_defense_engine.py`](../../integration/arp_defense_engine.py): Toàn bộ lõi thuật toán (`ContinuousTimeEwma`, `LeaseStore`, `V1StaticEngine`, `V2NudFsmEngine`, `V3AdaptiveEwmaEngine`).
- [`integration/lan_packets.py`](../../integration/lan_packets.py): Mở rộng BPF bắt thêm outgoing `ARP Request` từ M1 (`arp src host <M1> and arp dst host <M3> and arp[6:2] == 1`) để ghép cặp *solicited vs unsolicited* và phát hiện `DUAL_REPLY_RACE`; tách rõ `eth_src` (`frame[6:12]`) và `arp_hwsrc` (`frame[22:28]`); tùy chọn đẩy sự kiện ARP cục bộ qua `--defense-agent-url`.
- [`integration/lan_defense.py`](../../integration/lan_defense.py): Tích hợp engine (`--arp-mode v1|v2|v3`, mặc định `v3`), vòng lặp `tick()` mỗi `1s`, endpoint nội bộ `POST /api/internal/arp-event`, đồng bộ telemetry về `POST /api/telemetry/arp-defense`.
- [`integration/host_agent.py`](../../integration/host_agent.py): Bổ sung tùy chọn đính kèm `nud_state` cho mỗi dòng bảng ARP gửi về God-View.
- [`shared/schemas/telemetry.ts`](../../shared/schemas/telemetry.ts) & [`god-view/backend/src/server.ts`](../../god-view/backend/src/server.ts): Bổ sung schema `ArpDefenseSnapshot` và endpoint `POST /api/telemetry/arp-defense` hoàn toàn độc lập với luồng sự kiện từ Attacker Controller.
- [`god-view/frontend/index.html`](../../god-view/frontend/index.html), [`app.js`](../../god-view/frontend/app.js), [`style.css`](../../god-view/frontend/style.css): Hiển thị khối 3 dòng tối giản `#arp-defense-summary` trong thẻ `ARP CACHE`.

### 6.3. Bảo toàn luồng demo cũ vs Bật chế độ tự bảo vệ
- **Chế độ mặc định (`auto_protect = False`):** Chạy `lan_defense.py` như trước đây — engine V3 vẫn thu thập NUD, tính điểm CT-EWMA, chuyển FSM (`VERIFIED → CONFLICT`) và cập nhật God-View bình thường, nhưng **không tự ý ghim `PERMANENT`** khi Khiên L1 đang TẮT. Nhờ đó, pha demo "Tấn công thành công khi Khiên L1 TẮT" giữ nguyên 100% hành vi cũ. Khi Admin nhấn tắt L1 trên God-View, `auto_protect` cũng tự động về `False`.
- **Chế độ Tự bảo vệ (Adaptive Auto-Protect):** Khi muốn trình diễn khả năng tự ghim có Lease TTL 60s và tự phục hồi `PROTECTED → RECOVERY → VERIFIED`, thêm cờ `--auto-protect` ở `lan_defense.py` và `--defense-agent-url` ở `lan_packets.py`:
  ```bash
  # Trên Máy 1 (Target Server)
  sudo python3 integration/lan_defense.py --arp-mode v3 --auto-protect --lease-ttl 60 --monitor-mac <MAC_M3> ...
  sudo python3 integration/lan_packets.py --defense-agent-url http://127.0.0.1:18080 ...
  ```

---

## 7. Hướng dẫn Giải thích Các Trường trên God-View (`#arp-cache-card`)

Giao diện God-View được thiết kế theo phong cách tối giản (không hiển thị chữ giải thích dài dòng trên màn hình). Khi trình bày trước hội đồng, bạn có thể giải thích trực tiếp 3 dòng trong khung `ARP CACHE` như sau:

| Trường trên UI | Giá trị hiển thị | Ý nghĩa kỹ thuật cần giải thích khi bảo vệ |
| :--- | :--- | :--- |
| **`ANOMALY`** | Số thực `0.00` – `1.00` + thanh màu (`--` nếu chạy V1/V2) | Điểm bất thường **Continuous-Time EWMA ($E_k$)** cập nhật theo từng tick `1s` ($\tau = 6\text{s}$). Màu **Xanh** ($< 0.25$): bình thường; màu **Vàng/Cam** ($0.25\text{–}0.49$): xu hướng bất thường (`ELEVATED`); màu **Đỏ** ($\ge 0.50$): tấn công cường độ cao (`HIGH`). |
| **`SERVER`** | Badge FSM (`UNKNOWN`, `VERIFIED`, `SUSPICIOUS`, `CONFLICT`, `PROTECTED`, `RECOVERY`) + dòng phụ bên dưới | Trạng thái bảo vệ thực tế trên **Máy 1 (Linux Server)**. Dòng phụ cho biết đồng thời 3 thông tin: trạng thái **NUD** đọc từ kernel (`REACHABLE`, `STALE`, `PERMANENT`...), **Ownership** (`DYNAMIC`, `ADMIN_STATIC`, `AGENT_MANUAL`, `AGENT_LEASE`), và **thời gian lease còn lại** (ví dụ `42s`) nếu đang tự bảo vệ bằng lease. |
| **`CLIENT RISK`** | `NONE`, `ELEVATED`, `POSSIBLE MITM` | Đánh giá **nguy cơ phía Client** dựa trên bằng chứng quan sát tại Server. Lưu ý nhấn mạnh: ngay cả khi Server đã `PROTECTED` (bảng ARP M1 sạch), nếu mạng vẫn có ARP giả mạo thì `CLIENT RISK` vẫn giữ `POSSIBLE MITM` — dùng ngôn từ thận trọng ("có khả năng") chứ không khẳng định 100% vì M1 không kiểm soát trực tiếp bảng ARP trên máy Windows Client (giới hạn Asymmetric MITM). |

---

## 8. Kết quả Thực nghiệm Offline (V1 vs V2 vs V3)

Toàn bộ kết quả dưới đây được đo thực tế bằng bộ benchmark tái lập định danh [`integration/benchmark_arp_defense.py`](../../integration/benchmark_arp_defense.py) trên cùng 8 kịch bản trace có gán nhãn ground-truth (xuất tại [`docs/reports/arp-benchmark/benchmark_report.md`](../reports/arp-benchmark/benchmark_report.md)).

### 8.1. Tám kịch bản thực nghiệm chung
1. `T1_NORMAL_TCP_ACTIVE`: 300s lưu lượng TCP bình thường giữ Linux NUD `REACHABLE` gần như không phát sinh ARP (chứng minh không tụt điểm giả).
2. `T2_BENIGN_GARP_NOISE`: 120s có các đợt Gratuitous ARP hợp lệ theo RFC 5227 (3 gói cùng `CLIENT_MAC` trong 3s) kèm chuyển trạng thái `STALE → PROBE → REACHABLE` và `FAILED` thoáng qua.
3. `T3_SLOW_S2_SPOOF`: Tấn công S2 đặc trưng của PBL4 (chu kỳ 2s trong 16s), sau đó dừng để kiểm tra hồi phục.
4. `T4_FAST_ARP_FLOOD`: Tấn công flood tốc độ cao 20 gói/s trong 10s, xen kẽ gói dị biệt `eth_src != arp_hwsrc`.
5. `T5_INTERMITTENT_SPOOF_RECOVERY`: Hai đợt S2 gián đoạn (`5–15s` và `35–45s`) kèm `105s` yên tĩnh để kiểm tra Sliding Lease và chuỗi `PROTECTED → RECOVERY → VERIFIED`.
6. `T6A_PRE_POISONED_STARTUP`: Khởi động khi kernel đã bị đầu độc sẵn (`mac_verified = False`) — kiểm tra khả năng cảnh báo mà **không tự ghim nhầm gây Self-DoS**.
7. `T6B_ADMIN_STATIC_OWNERSHIP`: Kernel đã có sẵn `ADMIN_STATIC` khớp `CLIENT_MAC` — kiểm tra không bao giờ gỡ cấu hình của quản trị viên.
8. `T7_HDR_MISMATCH_STEALTH`: Gói ARP cố tình điền `arp_hwsrc == CLIENT_MAC` nhưng `eth_src == ATTACKER_MAC` để vượt qua bộ kiểm tra tĩnh chỉ so sánh IP–MAC.

### 8.2. Bảng so sánh tổng hợp (V1 vs V2 vs V3)

| Phiên bản | Precision | Recall | F1-score | FPR | MTTD (ms) | Algo Lat (µs) | Auto-Mit Lat (ms) | Auto-Mit Eps | Availability (%) | CPU (µs/ev) | Peak RAM (KB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **V1 (Baseline)** | 1.0000 | 0.7241 | 0.8400 | 0.0000 | 0.00 | 6.49 | N/A | 0 | 70.74% | 18.89 | 49.20 |
| **V2 (NUD+FSM)** | 0.8131 | 1.0000 | 0.8969 | 0.0476 | 0.00 | 8.00 | 5.00 | 3 | 100.00% | 20.08 | 43.11 |
| **V3 (Đề xuất)** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **0.00** | **10.02** | **5.00** | **3** | **100.00%** | **22.97** | **45.27** |

### 8.3. Phân rã kết quả theo từng kịch bản (TP / FP / FN & Availability)

| Kịch bản | V1 (TP/FP/FN, Avail) | V2 (TP/FP/FN, Avail) | V3 (TP/FP/FN, Avail) |
| :--- | :---: | :---: | :---: |
| `T1_NORMAL_TCP_ACTIVE` | 0/0/0 (100.0%) | 0/0/0 (100.0%) | 0/0/0 (100.0%) |
| `T2_BENIGN_GARP_NOISE` | 0/0/0 (100.0%) | **0/20/0** (100.0%) | **0/0/0** (100.0%) |
| `T3_SLOW_S2_SPOOF` | 16/0/0 (**15.0%**) | 16/0/0 (100.0%) | 16/0/0 (100.0%) |
| `T4_FAST_ARP_FLOOD` | 10/0/0 (**11.1%**) | 10/0/0 (100.0%) | 10/0/0 (100.0%) |
| `T5_INTERMITTENT_SPOOF_RECOVERY` | 22/0/0 (**2.7%**) | 22/0/0 (100.0%) | 22/0/0 (100.0%) |
| `T6A_PRE_POISONED_STARTUP` | 15/0/0 (N/A) | 15/0/0 (N/A) | 15/0/0 (N/A) |
| `T6B_ADMIN_STATIC_OWNERSHIP` | 0/0/**11** (100.0%) | 11/0/0 (100.0%) | 11/0/0 (100.0%) |
| `T7_HDR_MISMATCH_STEALTH` | 0/0/**13** (100.0%) | 13/0/0 (100.0%) | 13/0/0 (100.0%) |

**Nhận xét rút ra từ bảng thực nghiệm:**
- **Hạn chế của V1:**
  - *Availability tụt mạnh (70.74% tổng, chỉ còn 2.7%–15.0% trong các kịch bản T3–T5)* vì V1 không có cơ chế tự động ghim `AGENT_LEASE` khi bị tấn công lúc L1 đang tắt — cache của M1 bị đầu độc liên tục trong suốt phần còn lại của phiên.
  - *Bỏ sót tấn công (Recall = 0.7241, 24 FN):* Bỏ lọt hoàn toàn `T7_HDR_MISMATCH_STEALTH` (13 FN vì `arp_hwsrc` vẫn giả mạo đúng `CLIENT_MAC`) và không duy trì tín hiệu cảnh báo liên tục khi `ADMIN_STATIC` đang chặn ở `T6B` (11 FN).
- **Bước tiến & Hạn chế của V2:**
  - Nhờ NUD-Aware FSM + `AGENT_LEASE` + kiểm tra `eth_src != arp_hwsrc`, V2 kéo **Recall lên 1.0000** và **Availability lên 100.00%**, tự động mitigation cả 3 episode (`T3`, `T4`, `T5`).
  - Tuy nhiên V2 bị **20 tick False Positive (`FPR = 0.0476`, `Precision = 0.8131`)** ở `T2_BENIGN_GARP_NOISE` vì luật đếm ngưỡng cứng coi đợt 3 gói Gratuitous ARP vô hại là bất thường.
- **Ưu thế toàn diện của V3:**
  - Giữ trọn Recall `1.0000` và Availability `100.00%` của V2, đồng thời dùng Continuous-Time EWMA triệt tiêu hoàn toàn 20 FP ở `T2` → **Precision = 1.0000, F1 = 1.0000, FPR = 0.0000**.
  - **Chi phí tài nguyên cực thấp:** Độ trễ thuật toán chỉ tăng từ `6.49 µs` (V1) lên `10.02 µs` (V3) — tức chỉ tốn thêm **~3.5 µs/sự kiện**, CPU `22.97 µs/event` và Peak RAM chỉ `45.27 KB`, hoàn toàn chạy nhẹ trên bất kỳ Linux server nào.

### 8.4. Khảo sát độ nhạy tham số V3 (Parameter Sensitivity Sweep)

Để chứng minh bộ tham số $\tau = 6.0\text{s}, \theta_{\text{warn}} = 0.25, \theta_{\text{high}} = 0.50$ được chọn dựa trên thực nghiệm chứ không phải cảm tính, benchmark chạy quét lưới trên 9 tổ hợp tham số:

| $\tau$ (s) | $\theta_{\text{warn}}$ | $\theta_{\text{high}}$ | F1 | FPR | Max $E$ (Benign T2) | Max $E$ (S2 T3) | Biên tách (`Margin`) | T5 Recovery (s) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 3.0 | 0.20 | 0.45 | 1.0000 | 0.0000 | 0.0948 | 0.5798 | 0.4850 | 73.0 |
| 3.0 | 0.25 | 0.50 | 1.0000 | 0.0000 | 0.0948 | 0.5798 | 0.4850 | 72.0 |
| 3.0 | 0.35 | 0.60 | 1.0000 | 0.0000 | 0.0948 | 0.5798 | 0.4850 | 71.0 |
| 6.0 | 0.20 | 0.45 | 1.0000 | 0.0000 | 0.0591 | 0.5039 | 0.4448 | 75.0 |
| **6.0** | **0.25** | **0.50** | **1.0000** | **0.0000** | **0.0591** | **0.5039** | **0.4448** | **73.0** |
| 6.0 | 0.35 | 0.60 | 1.0000 | 0.0000 | 0.0591 | 0.5039 | 0.4448 | 71.0 |
| 10.0 | 0.20 | 0.45 | 1.0000 | 0.0000 | 0.0393 | 0.4190 | 0.3797 | 76.0 |
| 10.0 | 0.25 | 0.50 | 1.0000 | 0.0000 | 0.0393 | 0.4190 | 0.3797 | 74.0 |
| 10.0 | 0.35 | 0.60 | 1.0000 | 0.0000 | 0.0393 | 0.4190 | 0.3797 | 70.0 |

**Cơ sở chốt cấu hình mặc định $(\tau = 6.0\text{s},\; \theta_{\text{warn}} = 0.25,\; \theta_{\text{high}} = 0.50)$:**
- Nếu chọn $\tau = 3.0\text{s}$: nhạy hơn nhưng nhiễu benign đẩy `Max E (T2)` lên `0.0948` (tiệm cận $\theta_{\text{clear}} = 0.10$, dễ gây dao động với nhiễu mạnh hơn ngoài thực tế).
- Nếu chọn $\tau = 10.0\text{s}$: quá ì, khiến S2 chu kỳ 2s chỉ đạt `Max E (T3) = 0.4190` (chưa chạm ngưỡng $\theta_{\text{high}} = 0.50$), thu hẹp biên tách xuống `0.3797`.
- Tại **$\tau = 6.0\text{s}$**: `Max E (Benign T2) = 0.0591` (thấp hơn $\theta_{\text{warn}} = 0.25$ hơn **4 lần**), trong khi S2 chu kỳ 2s đạt **`0.5039`** (vượt chuẩn $\theta_{\text{high}} = 0.50$), tạo biên an toàn rộng **`Margin = 0.4448`**, đồng thời hồi phục gọn gàng sau `73.0s` (gồm `60s` lease + `~10s` recovery + `~3s` trễ suy giảm).

### 8.5. Phân biệt 3 loại độ trễ trên Linux (Tránh ngộ nhận khi báo cáo)
Khi bảo vệ đồ án, cần tách bạch rõ 3 khái niệm độ trễ:
1. **Algorithm Latency (~10.02 µs):** Thời gian CPU thực thi logic phân loại, cập nhật FSM và CT-EWMA trong Python.
2. **Detection Latency — MTTD:** Thời gian từ lúc gói tấn công đầu tiên chạm NIC đến khi Agent phát hiện. Trong benchmark offline với Hard Policy là `0 ms` (phát hiện ngay trên gói xung đột đầu tiên); trong mạng thực tế sẽ cộng thêm độ trễ poll của `pcapy` (`~20 ms` với `stop.wait(0.02)`) và vòng HTTP loopback nội bộ (`< 1–2 ms`).
3. **Mitigation Latency (~5 ms mô phỏng; ~10–30 ms trên Linux thực):** Thời gian từ khi phát hiện đến khi lệnh `ip neigh replace ... nud permanent` hoàn tất từ User Space vào Kernel Space.
- **Lưu ý trung thực về mặt kiến trúc:** Vì Agent Python chạy ở **User Space** còn Linux xử lý ARP cache ở **Kernel Space**, khi Khiên L1 đang tắt, gói ARP giả **đầu tiên** vẫn có thể kịp cập nhật kernel trước khi Agent kịp gọi `ip neigh replace` ghi đè lại `verified_mac` (trong vài chục mili-giây). Chỉ khi entry đã được ghim `PERMANENT` sẵn (`PROTECTED` / `ADMIN_STATIC`) thì kernel mới từ chối gói độc ngay từ gói đầu tiên ở mức micro-giây.

---

## 9. Hỏi – Đáp Nhanh Phục vụ Phản biện Đồ án

1. **Hỏi: Tại sao không bỏ hẳn `--monitor-mac` để hệ thống tự học MAC hoàn toàn tự động?**
   > **Đáp:** Vì ARP (RFC 826) không có cơ chế xác thực danh tính. Nếu bỏ Trust Anchor độc lập (`--monitor-mac`), máy tấn công có thể đầu độc ngay lúc khởi động (TOFU — *Trust On First Use* bị phá vỡ) khiến hệ thống tự ghim nhầm MAC của hacker và gây **Self-DoS**. Do đó thuật toán tách biệt rõ: `--monitor-mac` giữ vai trò **Authenticity**, còn NUD và CT-EWMA giữ vai trò **Reachability** và **Anomaly Detection**.

2. **Hỏi: Tại sao không dùng công thức `EWMA + Time Decay` $T_k = \alpha s_k + (1-\alpha)e^{-\lambda\Delta t}T_{k-1}$ mà lại đổi sang Continuous-Time EWMA chuẩn hóa?**
   > **Đáp:** Công thức cũ có tổng trọng số $< 1$, gây suy giảm kép và kéo điểm cân bằng $T^* < s$. Đặc biệt trên Linux, kết nối TCP bình thường giữ NUD `REACHABLE` nhờ `TCP ACK` mà không phát ARP mới, khiến công thức cũ làm tụt điểm của máy hợp lệ. Continuous-Time EWMA với $\alpha(\Delta t) = 1 - e^{-\Delta t/\tau}$ bảo toàn tổng trọng số bằng `1`, hội tụ chính xác về đầu vào $X$, bất biến với jitter và đánh giá xu hướng bất thường thay vì phạt máy im lặng.

3. **Hỏi: Nếu V3 dùng EWMA để làm mượt thì có bị chậm phát hiện khi attacker đánh S2 không?**
   > **Đáp:** Không. Vì V3 áp dụng **Hard Policy** cho mọi xung đột trực tiếp với `verified_mac` (`MAC_CONFLICT_*`, `DUAL_REPLY_RACE`, `KERNEL_CACHE_POISONED`) — nhảy thẳng sang `CONFLICT` ngay trên gói đầu tiên (MTTD = `0 ms` trong mô phỏng). EWMA chỉ làm mượt các tín hiệu phụ không đổi MAC (như Gratuitous ARP) để hạ FPR từ `0.0476` xuống `0.0000`, đồng thời đo cường độ tấn công và điều khiển pha hồi phục `PROTECTED → RECOVERY`.

4. **Hỏi: Nếu Máy 3 bị rớt mạng tạm thời làm Linux NUD chuyển sang `FAILED`, thuật toán có xóa `verified_mac` hay hiểu nhầm bị tấn công không?**
   > **Đáp:** Không. Thuật toán coi NUD chỉ là bằng chứng bổ sung về **Reachability**, không coi `FAILED` là bằng chứng thiết bị chắc chắn offline hay bị giả mạo; do đó `verified_mac` vẫn được giữ nguyên và không phát sinh cảnh báo giả (đã kiểm chứng trong `T2_BENIGN_GARP_NOISE` và unit test).

5. **Hỏi: Nếu Agent bị kill đột ngột trong lúc đang tự ghim `PERMANENT` 60s thì sao?**
   > **Đáp:** Mọi lease đều được lưu nguyên tử (`tmp + fsync + os.replace`) vào `leases.json` kèm Linux `boot_id`. Khi Agent khởi động lại, `reconcile_on_startup()` đối chiếu `leases.json` với `ip -j -s neigh`: nếu cùng phiên boot và lease đã quá hạn thì lập tức rollback về `STALE`; nếu còn hạn thì tiếp tục đếm ngược bình thường thay vì bị bỏ quên vĩnh viễn hay nhận nhầm thành `ADMIN_STATIC`.

6. **Hỏi: Tại sao trên giao diện chỉ ghi `POSSIBLE MITM` ở mục `CLIENT RISK` mà không khẳng định `CLIENT COMPROMISED`?**
   > **Đáp:** Vì hệ thống phòng thủ theo kiến trúc Server-centric trên Máy 1, không có Agent đọc bảng ARP của Windows Client. M1 chỉ thấy gói ARP giả mạo trên LAN nên chỉ đủ cơ sở kết luận **nguy cơ Asymmetric MITM có thể xảy ra** (`POSSIBLE MITM`), từ đó đưa ra khuyến nghị cảnh báo người dùng (ví dụ qua email) chứ không kết luận vượt quá bằng chứng kỹ thuật.
