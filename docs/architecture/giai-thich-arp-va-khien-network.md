# Hiểu ARP Spoofing S2 và khiên Network L1 trong PBL4

> Cập nhật 28/12/2026 — Worker đã được nâng cấp sang ARP hai chiều. Xem [luồng hai chiều và khôi phục](arp-hai-chieu.md) trước khi đọc tài liệu này. Các phần bên dưới mô tả snapshot ngày 27/12, bao gồm worker một chiều và giới hạn observer tại thời điểm đó. Khiên L1 trên Server vẫn chỉ bảo vệ binding Client tại Server.

Tài liệu dành cho thành viên Máy 2 cần hiểu nguyên lý, luồng thực thi và giới hạn bằng chứng của dự án để giải thích khi demo hoặc bảo vệ đồ án.

Đối chiếu ngày 27/12/2026 với working tree trên nhánh `develop-2`, commit nền `266b242`. Working tree đang có thay đổi local ở worker ARP, giao diện và kiểm thử. Phần PacketObserver và tab Loot dưới đây mô tả cả những thay đổi local đó. Vì vậy, một máy chỉ checkout commit nền có thể chưa có cùng chức năng.

Tài liệu được xây dựng từ mã nguồn và kiểm thử offline. Các IP là cấu hình nhóm đã cung cấp, không phải kết quả xác minh mạng tại thời điểm đọc tài liệu. Không thực thi lại S2 hoặc thay đổi khiên trên ba máy để viết tài liệu.

## 1. Ý tưởng cốt lõi

Máy 1 cần biết MAC của Máy 3 để gửi dữ liệu cho Máy 3 trong cùng LAN. S2 cố làm Máy 1 ghi nhận MAC của Máy 2 cho IP của Máy 3. Khi ánh xạ bị đổi, các frame từ Máy 1 gửi đến Máy 3 sẽ đi tới Máy 2. Worker chuẩn bị IPv4 forwarding để Máy 2 chuyển tiếp dữ liệu về Máy 3.

Khiên Network L1 bảo vệ ánh xạ đó bằng cách ghim IP Máy 3 với MAC đúng trong bảng neighbor của Máy 1. Phần thực thi nằm trong Linux trên Máy 1. God-View gửi lệnh điều khiển và hiển thị kết quả quan sát.

Ba điều cần hiểu riêng biệt là gói giả đã được gửi, bảng ARP đã bị thay đổi và giao tiếp đã đi qua Máy 2. Mỗi điều cần bằng chứng tương ứng.

## 2. Ba máy trong bài demo

| Ký hiệu | Vai trò | IPv4 | MAC |
| --- | --- | --- | --- |
| M1 | Target Server, chạy ElectroShop và các agent | `172.20.10.2` | `30:f6:ef:db:c4:78` |
| M2 | Attacker Controller và worker S2 | `172.20.10.4` | Gọi là `MAC_M2`, lấy từ interface thực tế |
| M3 | Windows chạy God-View và trình duyệt Client | `172.20.10.3` | Gọi là `MAC_M3`, cần baseline đúng của nhóm |

Interface M2 đã được xác định trong phiên làm việc là `wlo1`. MAC M2 và M3 chưa được cung cấp trong yêu cầu viết tài liệu, nên không điền giá trị giả.

M3 giữ hai vai trò. God-View nhận telemetry và gửi lệnh phòng thủ. Trình duyệt trên cùng máy tạo giao dịch với ElectroShop. Trong S2 của mô hình LAN này, `client_ip` trỏ đến M3.

| Tên trong code | Ý nghĩa ở nơi sử dụng |
| --- | --- |
| `target` trong worker S2 | M1 |
| `peer` trong worker S2 | M3, Client bị giả mạo IP |
| `local` trong worker S2 | M2 |
| `scope.peer` trong Defense Agent | M2, máy bị giới hạn hoặc chặn |
| `scope.monitor` trong Defense Agent | M3 |

Biến `peer` có nghĩa khác nhau giữa hai chương trình. Khi đọc code, phải xác định file trước khi suy ra nó chỉ máy nào.

## 3. IP, MAC và ARP liên quan thế nào?

IP xác định địa chỉ ở tầng mạng. MAC được dùng để giao frame trên liên kết cục bộ. Khi gửi đến một IP trực tiếp trong cùng LAN, hệ điều hành cần ánh xạ IP đó sang địa chỉ liên kết phù hợp. ARP cung cấp cơ chế tìm ánh xạ cho IPv4. Đây là chức năng được mô tả trong [RFC 826](https://www.rfc-editor.org/rfc/rfc826).

Ví dụ bình thường, bảng ARP của M1 có dòng tương đương sau.

```text
IP_M3 = 172.20.10.3  →  MAC_M3
```

Khi chưa có ánh xạ, M1 có thể phát ARP Request hỏi thiết bị sở hữu IP đó. M3 trả ARP Reply mang IP và MAC của mình. Các trường sender IP và sender MAC trong ARP cho phép bên nhận học hoặc cập nhật ánh xạ. Việc bên nhận có chấp nhận một cập nhật cụ thể còn phụ thuộc trạng thái neighbor và hệ thống thực tế.

S2 sử dụng một ARP Reply mang thông tin sai về chủ sở hữu IP_M3. ARP hoạt động ở tầng liên kết và không dùng cổng TCP/UDP. Số `18000` xuất hiện trong cột Target của History cho S2 là cách frontend dựng nhãn chung cho các kịch bản ngoài S1, không phải cổng của ARP.

Trong dự án, `L1_NETWORK` là tên lớp phòng thủ mạng. ARP thuộc tầng 2 OSI. Hai cách đánh số phục vụ hai mục đích khác nhau.

## 4. Chính xác S2 sửa ánh xạ nào?

Worker hướng gói giả đến M1 và tuyên bố IP_M3 thuộc MAC_M2.

| Thuộc tính | Ý nghĩa trong gói giả của worker |
| --- | --- |
| Ethernet source | MAC_M2 |
| Ethernet destination | MAC_M1 |
| ARP opcode | Reply, giá trị 2 |
| ARP sender IP, `psrc` | IP_M3 |
| ARP sender MAC, `hwsrc` | MAC_M2 |
| ARP target IP, `pdst` | IP_M1 |
| ARP target MAC, `hwdst` | MAC_M1 |

Nếu M1 chấp nhận cập nhật, bảng neighbor của M1 sẽ chuyển sang ánh xạ sau.

```text
Trước S2        172.20.10.3 → MAC_M3
Trong S2        172.20.10.3 → MAC_M2
Khi ghim đúng   172.20.10.3 → MAC_M3, trạng thái PERMANENT
```

Điểm dễ nhầm là IP nguồn mà gói ARP tuyên bố thuộc M3. Địa chỉ này không tự chứng minh M3 là bên thực hiện giả mạo. Cần đối chiếu MAC và baseline.

## 5. Vì sao chỉ một chiều đi qua M2?

Worker hiện tại chỉ gửi thông tin giả cho M1 về M3. Nó không đồng thời sửa ánh xạ M1 trong bảng neighbor của M3.

```mermaid
sequenceDiagram
    participant C as M3 Client
    participant A as M2 Attacker
    participant T as M1 Target
    Note over C,T: Trường hợp M1 đã nhận ánh xạ giả và forwarding hoạt động
    C->>T: HTTP request theo ánh xạ M1 trên Client
    T->>A: HTTP response, IP đích M3 và MAC đích M2
    A->>C: Linux chuyển tiếp response về M3
```

Chiều M1 → M3 chịu tác động trực tiếp. Chiều M3 → M1 có thể tiếp tục đi thẳng theo ánh xạ đúng của M3. Vì vậy khi Client đăng nhập, M2 có thể nhìn thấy dữ liệu trả về mà không thấy đầy đủ request đăng nhập.

PacketObserver có khả năng xử lý cả hai chiều nếu nhận được gói tương ứng. Khả năng xử lý trong code không bảo đảm mạng sẽ đưa cả hai chiều tới interface M2. Bật S2 không đồng nghĩa luôn có một bản sao hoàn chỉnh của mọi giao dịch HTTP.

## 6. Luồng từ nút LAUNCH đến worker Python

Các file chính là [app.js](../../attacker/public/app.js), [server.ts](../../attacker/src/server.ts), [catalog.ts](../../attacker/src/attacks/catalog.ts), [runs.ts](../../attacker/src/services/runs.ts), [common.py](../../attacker/scripts/common.py) và [arp_spoof.py](../../attacker/scripts/arp_spoof.py).

```mermaid
sequenceDiagram
    participant UI as Giao diện M2
    participant API as Attacker Controller
    participant W as Worker Python S2
    participant K as Linux trên M2
    participant G as God-View M3
    UI->>API: POST /api/v1/runs, scenario S2 và parameters
    API->>API: Kiểm tra tham số, tạo run_id, lưu STARTING
    API->>W: Spawn Python và gửi JSON cấu hình qua stdin
    W-->>API: ready qua stdout
    API-->>G: RUN_STATE và WORKER_EVENT
    W->>W: Kiểm tra LAN và MAC baseline
    W->>K: Chuẩn bị forwarding và quan sát
    W->>W: Vòng gửi ARP có giới hạn thời gian
    W-->>API: progress và số liệu quan sát
    W->>K: Khôi phục sau khi chạy hoặc bị dừng
    W-->>API: result
    API->>API: Chốt trạng thái run
    API-->>UI: Lịch sử và log qua API
    API-->>G: Kết quả và telemetry
```

`spawnHostRun()` tìm script theo catalog và khởi chạy bằng `spawn(..., shell: false)`. Cấu hình được truyền vào stdin của worker dưới dạng JSON. Với S2, cấu hình có thêm `arp` và `attacker_ip`.

Worker phát các dòng JSON với `ready`, `progress`, `result` hoặc `error`. Controller kiểm tra `run_id` và định dạng sự kiện rồi lưu, chuyển tiếp và cập nhật UI. `ready` làm run chuyển sang `RUNNING`, nhưng chưa có nghĩa bảng ARP của M1 đã đổi.

[telemetry.ts](../../attacker/src/services/telemetry.ts) ghi lịch sử và dùng outbox để gửi sự kiện tới God-View. `Pending telemetry` phản ánh hàng đợi này. Nó không đo số gói ARP đang đi trên LAN.

| Tham số S2 | Ý nghĩa trong code | Giới hạn hiện tại |
| --- | --- | --- |
| `duration_sec` | Thời gian vòng gửi gói giả | 1–15 giây, mặc định 8 |
| `interval_sec` | Khoảng chờ giữa các lượt gửi | 1–5 giây, mặc định 2 |
| `observe` | Bật observer và các sự kiện quan sát trong vòng lặp | 0 hoặc 1, mặc định 1 |

Thời gian History có thể dài hơn `duration_sec` vì còn khám phá MAC, chuẩn bị mạng, phục hồi và kết thúc tiến trình. `observe=0` không tắt bản thân vòng gửi gói.

## 7. Đọc worker S2 theo từng nhóm hàm

**Kiểm tra cấu hình bằng `limits()`, `private_ip()` và `mac()`**

Worker kiểm tra kiểu và giới hạn tham số, các dải IPv4 riêng được hỗ trợ và MAC unicast hợp lệ. Những bước này giảm việc chạy nhầm cấu hình. Chúng không chứng minh các máy đích đã sẵn sàng.

**Chọn mạng bằng `interface_for()`**

Hàm đọc interface đang hoạt động, tìm interface chứa IP_M2 và đối chiếu subnet. Các IP phải khác nhau. Route tới M1 và M3 phải trực tiếp trên interface đã chọn. Hàm từ chối route qua gateway và từ chối M1 hoặc M3 trùng gateway mặc định.

Điện thoại phát hotspot là cách triển khai trong runbook. Nguyên lý ARP không bắt buộc phải dùng điện thoại. Điều code cần là LAN trực tiếp phù hợp và các endpoint không rơi vào trường hợp bị từ chối.

**Xác minh ánh xạ bằng `discover()`**

Worker hỏi MAC của từng endpoint và chỉ tiếp tục khi nhận đúng một giá trị rõ ràng. Nếu cấu hình có MAC baseline, kết quả phải trùng baseline. M1 và M3 có cùng MAC cũng bị từ chối để tránh trường hợp proxy ARP hoặc mô hình mạng không đúng giả định.

**Quản lý phiên bằng `execute()`**

Hàm yêu cầu Linux và Scapy. Khóa theo network namespace ngăn hai worker S2 cùng sửa rồi khôi phục sysctl trong cùng namespace. Khóa này có phạm vi trên môi trường M2.

**Điều phối bằng `run()`**

Hàm chuẩn bị frame giả, frame khôi phục, forwarding và observer. Trong vòng thời gian cho phép, nó gửi frame, tăng bộ đếm và phát sự kiện. Nhánh `finally` xử lý khôi phục dù lượt chạy hoàn thành, bị hủy hoặc có lỗi.

## 8. IPv4 forwarding làm gì ở đây?

Khi frame đến MAC_M2 nhưng IP đích vẫn là IP_M3, M2 cần chuyển gói sang M3 để giao tiếp tiếp tục. Lớp `Forwarding` chuẩn bị chức năng này ở kernel.

`Forwarding.enable()` lưu các giá trị hiện có, bật `ip_forward` khi cần, xử lý trạng thái forwarding theo interface và tạm tắt gửi redirect ở các vị trí worker quản lý. Nó thêm một rule `FORWARD` giới hạn theo interface, IP nguồn M1, IP đích M3 và MAC nguồn M1. Rule có comment theo `run_id` để phục vụ dọn dẹp.

Theo [tài liệu Linux về IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html), đổi `ip_forward` có thể đặt lại các tham số mạng liên quan. Vì vậy worker lưu và khôi phục cả các giá trị per-interface, thay vì chỉ nhớ một bit bật/tắt.

Phải phân biệt hai nơi dùng firewall trong dự án.

| Nơi chạy | Chain | Mục đích trong code |
| --- | --- | --- |
| M2, worker S2 | `FORWARD` | Cho phép chuyển tiếp luồng M1 → M3 trong phiên |
| M1, Defense Agent | `INPUT` | Lọc TCP đi vào các dịch vụ trên M1 |

`INPUT` dành cho lưu lượng tới máy cục bộ, `FORWARD` dành cho lưu lượng được định tuyến xuyên qua máy. Định nghĩa này có trong [iptables manual](https://man7.org/linux/man-pages/man8/iptables.8.html).

Phần S2 này không thiết lập NAT hay HTTP proxy. Một phản hồi đi qua M2 vẫn mang cặp IP của M1 và M3. Cấu trúc Ethernet cho chặng truyền tiếp sẽ do hệ thống mạng xử lý.

## 9. Observer và dữ liệu trong tab Loot

Working tree hiện tại có `PacketObserver`, `_summarize_packet()` và `_sanitize_preview()` trong worker. Frontend có `collectS2Packets()`, `renderS2PacketLoot()` và `renderLoot()`.

Observer mở listener trên interface M2, giới hạn theo cặp IP M1/M3. Nó loại gói có Ethernet source là MAC_M2 để hạn chế đếm lại bản do chính M2 gửi ra. Tổng số gói phù hợp vẫn được đếm, nhưng chỉ tối đa 40 bản tóm tắt được lưu.

| Trường hiển thị | Nguồn và ý nghĩa |
| --- | --- |
| `seq` | Thứ tự gói phù hợp observer xử lý |
| `ts` | Thời điểm tạo bản tóm tắt trong worker |
| `direction` | Chiều IP `target->client` hoặc `client->target` |
| `src`, `dst` | IP và port nếu có |
| `proto` | Phân loại theo header hoặc dấu hiệu payload |
| `flags` | Cờ TCP nếu là TCP |
| `length` | Độ dài packet mà Scapy cung cấp |
| `info` | Dòng mô tả ngắn, có thể là dòng đầu HTTP |
| `preview` | Đoạn payload giới hạn độ dài, hoặc biểu diễn nhị phân |

HTTP được nhận diện khi payload của packet bắt đầu bằng một số tiền tố như phương thức HTTP hoặc `HTTP/`. Đây là xử lý từng packet. Code chưa ghép TCP stream để tái dựng đầy đủ một giao dịch, chưa ghép cặp mọi request/response và chưa xử lý toàn bộ các dạng body HTTP.

Một TCP segment có thể chỉ chứa một phần nội dung. Ngược lại, một segment có thể chứa dữ liệu vượt ranh giới mà giao diện muốn hiển thị. Vì thế số packet không bằng số request HTTP, và một dòng mang nhãn TCP vẫn có thể chứa phần tiếp theo của dữ liệu ứng dụng.

Nhánh nhận diện TLS chỉ phân loại theo port hoặc các byte đầu. Trong observer này không có chức năng giải mã TLS.

`_sanitize_preview()` giới hạn độ dài và xử lý ký tự để hiển thị. Hàm hiện tại không tự loại mật khẩu, cookie hay token. Tên hàm không mang ý nghĩa bảo đảm đã ẩn dữ liệu nhạy cảm.

Sự kiện `ARP_PACKET_CAPTURED` chuyển các bản tóm tắt về Controller và UI. Tên sự kiện nhắc ARP vì thuộc kịch bản S2, còn các packet mà observer này giữ là IPv4 như TCP, HTTP hoặc ICMP.

## 10. Khôi phục khi S2 kết thúc

Trong `finally`, nếu đã thử gửi gói giả, worker thực hiện 6 lần gửi frame khôi phục, cách nhau 0,25 giây. Thông tin ARP trong frame khôi phục đưa IP_M3 về MAC_M3.

Ethernet source của frame khôi phục vẫn dùng MAC_M2. Trường `ARP.hwsrc` mang MAC_M3. Đây là hai trường ở hai lớp dữ liệu khác nhau, và comment trong code nêu lựa chọn này cho môi trường Wi-Fi.

Worker giữ forwarding hoạt động trong lúc gửi khôi phục. Sau đó nó dừng observer, thu kết quả cuối, xóa rule `FORWARD` của phiên và trả sysctl về giá trị cũ. Cuối cùng socket được đóng.

`cleanup_pending=false` nghĩa worker không ghi nhận lỗi trong các thao tác dọn dẹp được theo dõi. Giá trị này chưa xác nhận M1 đã nhận frame sửa hoặc M3 đã nhận dữ liệu thành công. Dừng cưỡng bức, mất điện hoặc mất mạng có thể làm quá trình khôi phục không hoàn tất.

| Trường kết quả | Điều code thực sự biết |
| --- | --- |
| `send_calls_succeeded` | Số lời gọi gửi frame giả thành công ở phía worker |
| `restore_send_calls_succeeded` | Số lời gọi gửi frame khôi phục thành công |
| `target_cache_verified` | Hiện khởi tạo `false` và không được worker đổi thành `true` |
| `captured_packet_total` | Tổng gói observer chấp nhận theo bộ lọc của mình |
| `captured_packets_truncated` | Số quan sát vượt giới hạn 40 bản tóm tắt |
| `forwarding_path_verified` | Có quan sát gói từ M1 phù hợp kiểm tra nguồn của observer |
| `cleanup_errors` | Các phần dọn dẹp mà worker ghi nhận thất bại |
| `outcome=OBSERVED` | Hoàn tất công việc và ghi nhận quan sát, không tự kết luận đầu độc thành công |
| `outcome=INCONCLUSIVE` | Có hủy, lỗi chạy hoặc lỗi dọn dẹp trong nhánh xử lý của S2 |

Đặc biệt, `forwarding_path_verified` được suy ra khi `forwarded_from_target > 0`. Code không xác nhận gói đã được M2 gửi ra thành công và được M3 nhận. Tên trường mạnh hơn mức bằng chứng hiện có. Chuỗi summary gọi các packet là “forwarded” cũng cần được hiểu trong giới hạn này.

## 11. Khiên Network L1 gồm những gì?

Đối với mô hình LAN chạy [lan_defense.py](../../integration/lan_defense.py), L1 liên quan ba cơ chế sau.

| Cơ chế | Tác động | Cách được điều khiển |
| --- | --- | --- |
| Static ARP | Ghim IP_M3 → MAC_M3 trên M1 | Bật/tắt Network Shield |
| Lọc SYN | Giới hạn SYN từ M2 tới TCP 18000 trên M1 | Bật/tắt Network Shield |
| IP ban | Bỏ TCP từ M2 tới cổng 22 và 18000 | API block/unblock riêng |

`network_shield()` thay đổi rule `syn` và binding ARP. Nó không tự thêm rule `ban`. Việc bật L1 và bấm BLOCK IP có phạm vi tác động khác nhau trong implementation.

Rule SYN có `hashlimit-above 50/sec`, `hashlimit-burst 100`, nhóm theo IP nguồn và match cờ `--syn`. Những con số này là cấu hình giới hạn SYN của rule. Chúng không đại diện cho số request HTTP được phép mỗi giây, đặc biệt khi HTTP tái sử dụng kết nối.

Rule ban giới hạn đúng IP M2, IP M1, interface và hai cổng TCP nêu trên. Vì vậy tên IP ban không nên được diễn giải thành chặn mọi giao thức, mọi port hoặc mọi máy trong LAN.

Với S2, cơ chế trực tiếp bảo vệ ánh xạ là Static ARP. Hai rule iptables trên có điều kiện TCP, nên bản thân chúng không lọc frame ARP giả.

## 12. Luồng bật khiên từ God-View xuống Linux

```mermaid
sequenceDiagram
    participant UI as Dashboard M3
    participant GV as God-View backend M3
    participant DA as Defense Agent M1
    participant OS as Linux M1
    UI->>GV: POST /api/defense/toggle, layer l1
    GV->>GV: setLayer cập nhật trạng thái cục bộ
    GV->>DA: POST /api/defense/l1 với enabled
    DA->>DA: Xác minh Monitor, cấu hình và interface
    DA->>OS: Thay đổi rule SYN và neighbor binding
    DA->>OS: Đọc lại để kiểm tra
    DA-->>GV: success hoặc lỗi
    GV-->>UI: agent_synced và trạng thái lớp khiên
```

Hàm `TargetDefense.setLayerAndSync()` trong [defense.ts](../../god-view/backend/src/defense.ts) gọi Defense Agent ở M1, cổng 18080. Endpoint phía Agent được xử lý bởi `Firewall.dispatch()`.

Agent chỉ nhận nguồn từ IP Monitor được cấu hình. `Handler` còn kiểm tra `Origin`, định dạng JSON, kích thước body và các trường cho phép. [lan_scope.py](../../integration/lan_scope.py) đối chiếu ba IP với God-View và kiểm tra whitelist. Đây là các giới hạn truy cập theo thiết kế lab, không phải bằng chứng xác thực mật mã danh tính thiết bị.

**Điểm cần đọc kỹ trong God-View**

`setLayerAndSync()` đổi boolean cục bộ trước khi gọi Agent. Nếu Agent không phản hồi hoặc từ chối, hàm trả `agent_synced=false` nhưng giữ trạng thái cục bộ. Route toggle vẫn có thể trả `success=true` với khiên đang bật theo trạng thái của God-View.

Vì vậy cần đọc cả `agent_synced`, `agent_error` nếu có và trạng thái trên M1. Màu khiên ON riêng lẻ chưa đủ xác nhận kernel đã được cấu hình.

## 13. `Firewall.binding()` bảo vệ bảng ARP thế nào?

Hàm đọc neighbor của IP_M3 trên interface M1. Nó kiểm tra MAC đang quan sát với MAC tin cậy được truyền qua `--monitor-mac`.

Có hai biến cần hiểu rõ.

| Biến | Ý nghĩa |
| --- | --- |
| `mac_verified` | Tiến trình Agent đã từng xác minh baseline MAC |
| `pinned` | Agent đang quản lý một binding do nó ghim |

Khi bật ghim lần đầu, MAC phải khớp và neighbor cần có trạng thái động hợp lệ như `REACHABLE`, `STALE`, `DELAY` hoặc `PROBE`. Nếu đã có entry `PERMANENT` đúng từ quản trị viên, Agent giữ nó và không nhận quyền sở hữu entry đó.

Sau khi baseline đã được xác minh, Agent có thể sửa một entry động bị đầu độc về MAC đúng. Nó từ chối thay một entry `PERMANENT` khác do quản trị viên cài.

Thao tác chính trong code là `ip neigh replace` cho IP_M3 và MAC_M3, với `nud permanent` khi bật. Khi tắt binding mà Agent sở hữu, code đưa về `nud stale` rồi đọc lại để kiểm tra.

Linux định nghĩa `PERMANENT` là entry có hiệu lực lâu dài và được quản lý bằng thao tác quản trị. `REACHABLE` có thời hạn xác nhận, còn `STALE` là trạng thái cần được xác minh lại khi sử dụng. Xem [ip-neighbour manual](https://man7.org/linux/man-pages/man8/ip-neighbour.8.html).

Trong bài demo, entry đúng ở `PERMANENT` giúp giữ MAC đích cho IP_M3 khi nhận ARP Reply giả. Gói giả vẫn có thể xuất hiện ở sniffer. Bằng chứng phòng thủ là ánh xạ được giữ đúng và giao tiếp hợp lệ tiếp tục.

`network_shield()` còn có nhánh khôi phục trạng thái trước đó khi một bước lỗi. Ví dụ nếu đã đổi rule SYN rồi bước ghim ARP thất bại, nó cố đưa rule SYN về trạng thái cũ.

**Lưu ý trạng thái lúc khởi động**

Trong `main()`, nếu có `--monitor-mac`, Agent gọi `binding(True)` ngay khi khởi động. Nếu có `--syn-filter`, nó cũng bật rule SYN ngay. Trạng thái thực trên M1 vì vậy có thể đã được bảo vệ trước khi người demo bấm khiên trên dashboard.

Khi dừng Agent bình thường, `finally` gọi `reset()`. Hàm gỡ các rule do nó quản lý, trả binding do nó sở hữu về động và khôi phục phần L2. Entry cố định có sẵn của quản trị viên được giữ theo logic ownership.

## 14. God-View phát hiện ARP từ đâu?

Có ba nguồn sự kiện quan trọng, với mức bằng chứng khác nhau.

| Nguồn | File chính | Dữ liệu mang tới |
| --- | --- | --- |
| Attacker worker | `arp_spoof.py`, `telemetry.ts` | S2 đang chạy, các lời gọi gửi, số quan sát và kết quả |
| Host telemetry trên M1 | `host_agent.py`, `lan_agent.py` | Bảng ARP đọc từ `/proc/net/arp` |
| Sniffer trên M1 | `lan_packets.py` | Header gói thực đi vào interface M1 |

**Đường đọc bảng ARP**

[host_agent.py](../../integration/host_agent.py) đọc `/proc/net/arp` bằng `neighbors()`. `collect()` so MAC quan sát với `HOST_AGENT_PEER_MAC` và tạo `expected_mac`, `spoofed` nếu có baseline. Với Target LAN, peer cần đối chiếu là M3.

Không có baseline thì agent vẫn có thể gửi quan sát thô `arp_neighbors`, nhưng không tạo kết luận `arp_table` theo cùng cách. Phải có MAC kỳ vọng đúng mới đánh giá sai lệch có ý nghĩa.

**Đường bắt gói trên M1**

[lan_packets.py](../../integration/lan_packets.py) dùng `pcapy`, giới hạn snapshot 48 byte và gửi metadata tới `/api/telemetry/packets`. Với ARP, nó đọc sender IP và sender MAC trong ARP header. Vì vậy gói giả có thể hiện IP nguồn M3 cùng MAC của M2.

Sniffer này và PacketObserver trên M2 là hai thành phần khác nhau. Sniffer M1 phục vụ telemetry phòng thủ và chủ yếu đọc header. Observer M2 trong working tree hiện tại còn tạo payload preview.

**Luật phát hiện**

[detection-rules.ts](../../god-view/backend/src/detection-rules.ts) có luật `L1-ARP-001`. Trong `ingestCapturedPacket()`, ARP Reply có sender MAC lệch baseline của IP bị giả mạo có thể tạo rule hit với metadata `arp_mac_mismatch=true`. Những dấu hiệu giả mạo tường minh khác cũng có nhánh đánh giá.

`evaluateHostTelemetry()` tạo rule hit khi agent gửi entry `spoofed`. `evaluateAttackEvent()` cũng ánh xạ sự kiện S2 sang luật ARP. Do đó một cảnh báo S2 có thể xuất phát từ hoạt động worker, dù chưa có bằng chứng độc lập rằng bảng ARP đã đổi.

## 15. Auto-Mitigation phản ứng thế nào?

`processRuleHitsWithAutoMitigation()` chuyển rule hit đến `handleRuleHitAutoMitigation()` trong `defense.ts`.

Nếu Auto-Mitigation tắt, hàm không thực hiện hành động tự động. Nếu bật và cho phép Auto-Enable Shield, hit mạng có thể yêu cầu bật L1. Nếu cho phép Auto-Block IP, các hit phù hợp có thể kích hoạt chặn IP.

Nhánh có `arp_mac_mismatch=true` đặc biệt quan trọng. Nó chọn chiến lược Static ARP và bỏ qua tự động ban IP nguồn của gói đó. IP nguồn đang được tuyên bố có thể chính là IP M3 bị mạo danh. Chặn địa chỉ này sẽ ảnh hưởng Client/Monitor.

Các hit từ Host Telemetry hoặc Attacker Event không nhất thiết mang cùng metadata. Host telemetry hiện gán nguồn cảnh báo về IP Attacker đã cấu hình. Vì vậy không nên diễn giải mọi cảnh báo ARP đều đi qua một nhánh xử lý hoàn toàn giống nhau.

Auto-Mitigation cũng sử dụng `setLayerAndSync()`, nên vẫn chịu hạn chế đồng bộ đã nêu. Kết quả phản ứng trên dashboard cần được đối chiếu với Agent và neighbor table.

## 16. Bằng chứng nào đủ để kết luận?

| Điều muốn chứng minh | Bằng chứng nên có | Điều chưa đủ |
| --- | --- | --- |
| Worker đã thử giả mạo | Lời gọi gửi và header gói quan sát ở M1 | Chỉ có `RUNNING` |
| M1 thực sự bị đầu độc | Entry IP_M3 trên M1 đổi sang MAC_M2 | Chỉ có `ARP_REPLY_SENT` |
| M2 nhận dữ liệu của cặp M1/M3 | Packet đúng cặp IP, đúng chiều và thời điểm | Chỉ có `COMPLETED` |
| M2 chuyển tiếp thành công đến M3 | Đối chiếu quan sát ở M2 với việc M3 nhận phản hồi | Chỉ có `forwarding_path_verified=true` |
| Khiên đã được áp dụng | Agent xác nhận và entry đúng ở `PERMANENT` | Chỉ có boolean L1 trên God-View |
| Khiên chống được đổi ánh xạ | Có gói giả trong cùng khoảng thời gian nhưng entry vẫn đúng | Chỉ có nhãn `BLOCKED` |
| Khôi phục thành công | Neighbor trở về đúng trạng thái mong muốn và giao tiếp bình thường | Chỉ có số lần gửi khôi phục |

Trong [server.ts](../../god-view/backend/src/server.ts), `applyHostArpTable()` có nhánh khi `defense.l1Network=true` sẽ giữ các entry sạch rồi gọi `restoreCleanArpTable()`. Xử lý packet ARP và Auto-Mitigation cũng có thể cập nhật màu, verdict hoặc bảng hiển thị dựa trên trạng thái khiên.

Vì vậy dashboard có thể trình bày trạng thái sạch hoặc bị chặn dựa trên suy luận của controller. Để báo cáo kết quả chính xác, luôn ghi nguồn bằng chứng và thời điểm. Bảng ARP được đọc trực tiếp trên M1 có giá trị xác minh khác với bảng mà UI dựng lại.

## 17. Cách đọc một lượt demo mà không hiểu nhầm

1. Xác nhận baseline IP_M3 → MAC_M3 trên M1 và trạng thái động/cố định trước phiên. Nếu đã `PERMANENT`, pha được gọi là “khiên tắt” có thể chưa phản ánh đúng hệ điều hành.
2. Trong khoảng S2 hoạt động, đối chiếu log worker với metadata ARP tại M1. Điều này xác nhận hành vi và thời điểm.
3. Kiểm tra entry trên M1 trong cùng khoảng đó. Ánh xạ sang MAC_M2 mới là bằng chứng trực tiếp của đầu độc cache.
4. Đọc observer M2 cùng với phản hồi M3 thực nhận. Ghi rõ chiều có dữ liệu và giới hạn packet capture.
5. Khi bật khiên, kiểm tra `agent_synced` và trạng thái `PERMANENT` ở M1. Sau đó đối chiếu việc ánh xạ được giữ đúng trước những gói giả quan sát được.
6. Khi kết thúc, kiểm tra trạng thái khôi phục trên M1 và số liệu cleanup. `STALE` tự nó không biểu thị lỗi hoặc đầu độc, phải xem cả MAC.

Một lệnh chỉ đọc hữu ích trên M1 là `ip neigh show to 172.20.10.3`. Kết quả cần ghi cùng interface và thời điểm để tránh nhầm dữ liệu cũ hoặc interface khác.

## 18. Những câu hỏi thường gặp khi bảo vệ

**ARP Spoofing có đổi địa chỉ IP của máy không?**

Worker làm sai ánh xạ IP–MAC mà M1 sử dụng. Các địa chỉ IP của ba máy trong cấu hình vẫn giữ nguyên.

**Tại sao worker vẫn hoàn tất khi L1 đã bật?**

Worker có thể gửi frame và chạy đủ vòng thời gian dù M1 giữ entry cố định. `COMPLETED` phản ánh vòng đời chương trình, còn mức tác động phải đọc từ số liệu và M1.

**Tại sao khi bật L1 vẫn thấy gói ARP giả trên Wireshark?**

Việc quan sát frame và việc kernel cập nhật neighbor table là hai sự kiện riêng. Cơ chế ghim bảo vệ ánh xạ được sử dụng cho IP_M3.

**Chặn IP M2 có đủ bảo vệ bảng ARP không?**

Rule ban hiện tại match TCP tới hai cổng trên M1. Phần bảo vệ trực tiếp binding ARP được thực hiện bởi `Firewall.binding()`.

**Tại sao không thấy đủ HTTP login trong Loot?**

Luồng S2 chỉ chủ động tác động một chiều. Ngoài ra observer giới hạn số packet, không ghép TCP stream, có thể bắt đầu muộn hoặc gặp lỗi mở listener. Với TLS, code hiện tại chỉ nhận diện loại lưu lượng.

**Không có packet trong Loot thì khiên chắc chắn chặn thành công không?**

Chưa đủ kết luận. Có thể lúc đó không có giao dịch, đường truyền không qua M2, observer không mở được hoặc đã bỏ lỡ thời điểm. `PacketObserver.start()` có thể trả `false`, trong khi `run()` hiện vẫn tiếp tục và không đưa riêng lỗi observer vào kết quả cuối.

**Static ARP bảo vệ toàn mạng không?**

Trong implementation này, Agent quản lý binding M3 trên một interface của M1. Nó không triển khai bảo vệ tất cả IP, tất cả client, switch hoặc IPv6. Nếu IP/MAC hợp lệ thay đổi, baseline và entry ghim cần được quản lý tương ứng.

**Bảng MAC trên switch có phải bảng ARP không?**

Bảng ARP mà code đọc ánh xạ IPv4 sang MAC tại host. Bảng chuyển tiếp của switch ánh xạ MAC sang cổng. Worker và Defense Agent trong tài liệu này thao tác hoặc quan sát trạng thái neighbor của host.

## 19. Bản đồ code để tự đọc tiếp

| File | Điểm bắt đầu nên đọc |
| --- | --- |
| [attacker/src/config.ts](../../attacker/src/config.ts) | `arp`, các biến `S2_*` và fallback cấu hình cũ |
| [attacker/src/attacks/catalog.ts](../../attacker/src/attacks/catalog.ts) | Kịch bản S2, script và tham số |
| [attacker/src/services/runs.ts](../../attacker/src/services/runs.ts) | `spawnHostRun()`, nhận JSON stdout, finalize và stop |
| [attacker/scripts/common.py](../../attacker/scripts/common.py) | `event()`, `result()`, xử lý dừng |
| [attacker/scripts/arp_spoof.py](../../attacker/scripts/arp_spoof.py) | `interface_for()`, `discover()`, `Forwarding`, `PacketObserver`, `run()` |
| [attacker/public/app.js](../../attacker/public/app.js) | `collectS2Packets()`, `renderS2PacketLoot()`, `renderLoot()` |
| [integration/lan_defense.py](../../integration/lan_defense.py) | `Firewall.binding()`, `network_shield()`, `dispatch()`, `main()` |
| [integration/lan_scope.py](../../integration/lan_scope.py) | Xác minh endpoint, interface và whitelist |
| [integration/host_agent.py](../../integration/host_agent.py) | `neighbors()`, `collect()` |
| [integration/lan_packets.py](../../integration/lan_packets.py) | `capture_filter()`, `event()`, `SNAPLEN` |
| [god-view/backend/src/detection-rules.ts](../../god-view/backend/src/detection-rules.ts) | `L1-ARP-001`, ba đường nhận bằng chứng |
| [god-view/backend/src/defense.ts](../../god-view/backend/src/defense.ts) | `setLayerAndSync()`, `handleRuleHitAutoMitigation()` |
| [god-view/backend/src/server.ts](../../god-view/backend/src/server.ts) | Route toggle, ingest packet, `applyHostArpTable()` |

Phần mô tả trên ưu tiên code native LAN của `lan_defense.py`. Comment cũ trong God-View có thể nhắc script shell bật/tắt khiên. Cần lần theo endpoint Agent thực đang dùng để xác định nơi thực thi.

## 20. Mức kiểm chứng của tài liệu

Đã chạy 24 kiểm thử trong [integration/test_lan_services.py](../../integration/test_lan_services.py), tất cả đạt. Bộ này bao gồm parser packet, scope, kiểm tra rule firewall, rollback và ownership của binding.

Đã chạy 6 kiểm thử trong [attacker/tests/test_arp_spoof.py](../../attacker/tests/test_arp_spoof.py), tất cả đạt với Python trong `.venv`. Phần mở listener được vô hiệu hóa trong lần kiểm thử này. Các thao tác gửi gói, command và sysctl của bài kiểm thử dùng mock hoặc thư mục tạm. Phần xử lý packet vẫn được kiểm tra bằng packet dựng trong bộ nhớ.

Python hệ thống ban đầu bỏ qua 4 kiểm thử vì thiếu Scapy. `.venv` có Scapy nhưng sandbox chặn đọc interface lúc import, nên lần chạy cuối dùng quyền thực thi bên ngoài sandbox với listener bị vô hiệu hóa như mô tả trên.

Các kết quả này hỗ trợ kiểm chứng cách đọc code và các nhánh logic. Chúng không xác nhận packet đã đi qua hotspot thật hoặc khiên đã chặn S2 trên máy của nhóm trong một phiên demo cụ thể.
