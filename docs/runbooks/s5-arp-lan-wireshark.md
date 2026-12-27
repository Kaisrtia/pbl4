# Chuẩn bị bằng chứng ARP trên ba máy LAN

Tài liệu này bổ sung cho [hướng dẫn ba máy](../huong-dan-setup-demo-3-may-lan.md). Các địa chỉ được điền sau khi kết nối hotspot. S5 của controller chạy worker `attacker/scripts/arp_spoof.py` bằng Scapy. IP và MAC được cấu hình trên Attacker, không nhận địa chỉ đích từ yêu cầu chạy trên trình duyệt.

## Cấu hình điền tại buổi tổng duyệt

| Trường | Vai trò | Giá trị thực tế |
| --- | --- | --- |
| IP_M1 | IPv4 Target Linux | Chưa điền |
| IFACE_M1 | Card LAN/Wi-Fi Target để bắt gói | Chưa điền |
| MAC_M1 | MAC thật của card đó | Chưa điền |
| IP_M2 | IPv4 Attacker | Chưa điền |
| IFACE_M2 | Card LAN/Wi-Fi Attacker | Chưa điền |
| MAC_M2 | MAC thật của card đó | Chưa điền |
| IP_M3 | IPv4 God-View, cũng là Client theo cấu hình LAN hiện tại | Chưa điền |
| MAC_M3 | MAC thật của card LAN/Wi-Fi God-View | Chưa điền |
| Gateway | IP của hotspot để loại khỏi phạm vi thử nghiệm | Chưa điền |
| Target HTTP | Cổng ElectroShop | 18000 |
| Target Agent | Cổng điều khiển phòng thủ | 18080 |
| God-View | Cổng giám sát | 4000 |

Lấy MAC trực tiếp trên từng máy trước khi thử nghiệm. Trên Linux dùng `ip -4 addr show` và `ip link show`. Trên Windows dùng `ipconfig /all`. Kiểm tra lại khi đổi hotspot hoặc bật MAC ngẫu nhiên.

## Chọn đúng controller

Lệnh `node attacker/dist/demo.js` phát lại vòng S1/S2/S3/S5. `attacker/src/demo.ts` khai báo `execution_mode: simulated` và không gọi các worker tấn công. Bấm Start trên giao diện đó chưa tạo ra các gói của những kịch bản này. Lưu lượng HTTP từ trình duyệt và công cụ L7 chạy riêng có thể được bắt thực tế.

Controller `attacker/dist/index.js` đã chuyển S5 sang `arp_spoof.py` và gắn nhãn `execution_mode=real`. `network_replay.py` còn được giữ làm fixture cho các bài phát lại. Để chạy S5 thật, thay lệnh khởi động `demo.js` trong hướng dẫn ba máy bằng quy trình dưới đây.

## Mức bằng chứng cần phân biệt

| Thực nghiệm | Bằng chứng cần thu | Kết luận phù hợp |
| --- | --- | --- |
| ARP Request/Reply bình thường | Gói tin bắt tại Target | Hai máy thực sự trao đổi ARP |
| ARP giả mạo khi Target đã ghim Static ARP | Gói Reply giả mạo, bảng ARP vẫn giữ MAC đúng | Có gói giả mạo tới Target, ánh xạ được bảo vệ trong lần thử |
| ARP giả mạo khi chưa ghim | Gói Reply giả mạo và bảng ARP đổi sang MAC Attacker | Đầu độc bảng ARP thành công trong lần thử |
| MitM chuyển tiếp | Bằng chứng đường đi và kết nối ứng dụng qua Attacker | Lưu lượng ứng dụng thực sự đi qua Attacker |

Gói giả mạo trên Wireshark chưa đủ chứng minh đầu độc thành công. Bảng ARP thay đổi cũng chưa đủ chứng minh chuyển tiếp MitM hoạt động.

## Đối chiếu trên Target

Mở Wireshark trên Máy 1, chọn `IFACE_M1`. Với gói giả mạo danh tính Máy 3 gửi đến Máy 1, thay các ký hiệu dưới đây bằng giá trị thật trong Display Filter.

```text
arp.opcode == 2 && arp.src.proto_ipv4 == <IP_M3> && arp.dst.proto_ipv4 == <IP_M1>
```

Đối chiếu `Sender IP address` với `IP_M3` và `Sender MAC address` với MAC thật đã ghi của Máy 3. Gói giả mạo dự kiến khai báo IP Máy 3 cùng MAC Máy 2. Bộ thu thập `lan_packets.py` nhận cả IP nguồn ARP của Máy 2 và Client hướng đến Target. Client mặc định là Máy 3 trong LAN, lấy từ `CLIENT_IP` trong Docker hoặc `--arp-client-ip` nếu truyền rõ. Bộ thu thập giữ nguyên IP được khai báo và MAC quan sát được. Phạm vi TCP vẫn là Máy 2 đến dịch vụ trên Máy 1.

Đọc bảng ARP trực tiếp trên Máy 1 trước, trong và sau thử nghiệm bằng lệnh sau, sau khi điền địa chỉ và tên card.

```bash
ip neigh show to <IP_M3> dev <IFACE_M1>
```

Nếu dùng Static ARP, xác nhận MAC đúng và trạng thái `PERMANENT` trước khi phát gói. Nút bật khiên trên giao diện chưa thay thế được kiểm tra bảng ARP trên hệ điều hành.

## Phạm vi ảnh hưởng và nghiệm thu

ARP ánh xạ địa chỉ IP sang MAC. Đầu độc ánh xạ Máy 3 trên Máy 1 có thể ảnh hưởng mọi lưu lượng Máy 1 gửi đến Máy 3, gồm telemetry và phản hồi lệnh điều khiển. Chuyển tiếp trên Attacker, giới hạn thời gian và gói khôi phục có thể giảm rủi ro nhưng không bảo đảm không mất gói hay ngắt kết nối.

Nếu chọn trình diễn phòng thủ với Static ARP, duy trì khiên trong toàn bộ lượt thử. Việc Reset Lab hoặc tắt khiên trong khi còn phát gói có thể gỡ ánh xạ bảo vệ. Chỉ tiến hành dọn dẹp sau khi xác nhận nguồn phát đã dừng.

Lưu file capture tại Target và ghi kết quả kiểm tra trước, trong, sau thử nghiệm cho các mục sau.

- Truy cập ElectroShop từ Máy 2 và Máy 3.
- Heartbeat và thời điểm telemetry mới nhất trên God-View.
- Trạng thái Agent và khả năng điều khiển sau khi nguồn phát đã dừng.
- MAC trong bảng ARP của Target.
- Lỗi HTTP, thời gian phản hồi và số lần kết nối thất bại quan sát được.

Chỉ kết luận “không ghi nhận gián đoạn trong lượt thử với cấu hình này” nếu các phép đo hỗ trợ nhận định đó. Chưa kiểm thử trên ba máy và hotspot thực tế thì chưa có cơ sở bảo đảm kết quả khi báo cáo.

Tài liệu đối chiếu gồm [hướng dẫn bắt gói Ethernet của Wireshark](https://wiki.wireshark.org/CaptureSetup/Ethernet) và [mô tả ARP Spoofing của Cisco](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x/m-configuring-dai.pdf).

## Cài và chạy trên Máy 2 Linux

Máy 2 cần `iproute2`, `iptables`, Python với venv và Node.js >= 22. Trên Ubuntu/Debian có thể cài các gói mạng bằng `sudo apt-get install -y iproute2 iptables python3-venv`.

Tại thư mục gốc dự án, cài môi trường Python và build controller.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r attacker/requirements.txt
npm --prefix attacker ci
npm --prefix attacker run build
```

Dùng [mẫu cấu hình LAN](../../attacker/.env.lan.example) để tạo `attacker/.env`. Nếu file đã có, bổ sung các biến tương ứng thay vì ghi đè thông tin SSH. Điền IP Máy 1/2/3 sau khi kết nối hotspot, đặt đường dẫn tuyệt đối `PYTHON_BIN`, tạo token bằng lệnh có sẵn trong mẫu. Nên điền `S5_TARGET_MAC` và `S5_CLIENT_MAC` từ card mạng thật của hai máy. Khi để trống, worker học MAC qua ARP trước lượt thử, nên cần bắt đầu trên mạng có ánh xạ sạch. MAC đang bị giả mạo từ nguồn khác không thể được xác thực chỉ bằng ARP.

Chạy controller với quyền quản lý mạng trên Máy 2 Linux.

```bash
sudo "$(command -v node)" attacker/dist/index.js
```

Mở `http://<IP_M2>:19090`, nhập token vừa cấu hình, chọn S5. `duration_sec` là thời gian phát gói, `interval_sec` là khoảng cách giữa các lần phát, `observe` bật/tắt sự kiện tiến trình trên controller. Tắt `observe` vẫn phát gói ARP. Bắt đầu với 4 giây và khoảng cách 1 giây.

Worker kiểm tra ba IP khác nhau, cùng subnet trên card của `HACKER_IP`, không phải default gateway, và hai endpoint trả lời ARP với MAC riêng biệt. Windows Attacker chưa được worker hỗ trợ vì việc chuyển tiếp và hoàn tác hiện dùng Linux sysctl/iptables. Máy 3 vẫn có thể dùng Windows.

## Luồng thực thi và dọn dẹp

1. Xác minh interface, phân giải MAC Target và Client bằng ARP, đối chiếu MAC đã cấu hình nếu có.
2. Lưu `ip_forward` và các thiết lập forwarding/redirect liên quan, bật chuyển tiếp, thêm luật `FORWARD` riêng cho chiều Target tới Client trên đúng interface và MAC Target.
3. Gửi unicast ARP Reply tới Target, khai báo IP Client với MAC Attacker. Bảng ARP của Client không bị đầu độc. Chiều Target tới Client có thể đi qua Attacker, chiều ngược lại vẫn đi trực tiếp.
4. Trong `finally`, gửi 6 ARP Reply khôi phục MAC Client thật, cách nhau 250 ms, trong lúc còn chuyển tiếp. Sau đó gỡ luật riêng và khôi phục thiết lập ban đầu.

`SIGTERM`, `SIGINT` và lỗi trong vòng phát đều đi qua `finally`. `SIGKILL`, máy mất điện hoặc mất interface có thể ngăn dọn dẹp. `cleanup_pending=true` báo lỗi dọn dẹp phát hiện được. `cleanup_pending=false` chỉ xác nhận các thao tác dọn dẹp phía Attacker đã hoàn tất, chưa xác nhận bảng ARP phía Target. Worker báo rõ `target_cache_verified=false` và `forwarding_path_verified=false` để tránh suy diễn từ số lần gửi.

Linux có thể vẫn chặn chuyển tiếp ở lớp firewall khác. Vì vậy kết quả Docker bên dưới không bảo đảm hotspot/LAN khác sẽ có cùng kết quả. Không thay thế toàn bộ firewall và không đổi chính sách FORWARD chung.

## Bằng chứng cache thật trên Máy 1

Khởi động Defense Agent với `--monitor-mac` đúng theo hướng dẫn gốc để xác minh baseline trước lượt thử. Agent nhớ MAC đã xác minh, cho phép bật L1 để sửa lại ánh xạ động đã bị đầu độc. Agent vẫn từ chối baseline sai ở lần xác minh đầu và không thay Static ARP khác của quản trị viên.

Truyền MAC Client thật cho Host Telemetry Agent để God-View nhận kết luận từ bảng ARP của hệ điều hành.

```bash
HOST_AGENT_PEER_MAC=<MAC_M3> python3 integration/lan_agent.py --godview-ip <IP_M3>
```

Agent khởi động theo hướng dẫn gốc đã ghim ARP. Muốn kiểm thử L1 tắt, dùng nút L1 trên God-View và xác nhận `ip neigh` không còn `PERMANENT` trước khi Start S5. Đọc đồng thời `/proc/net/arp` và `ip neigh` trên Target.

```bash
cat /proc/net/arp
ip neigh show to <IP_M3> dev <IFACE_M1>
```

God-View không tự xóa trạng thái ARP chỉ vì worker thật gửi STOPPED/COMPLETED. Host telemetry với MAC đã khôi phục sẽ cập nhật lại bảng. Nếu không cấu hình baseline cho Host Agent, bảng trên giao diện có thể giữ cảnh báo cũ dù worker đã dừng.

Dùng Stop S5 và đợi trạng thái STOPPED/COMPLETED, kiểm tra MAC đúng rồi mới Reset Lab. Luồng Reset Lab hiện gửi yêu cầu dọn nhiều dịch vụ song song và không chờ xác minh cache Target. Không dựa vào cam kết reset dưới 3 giây của luồng mô phỏng cho thử nghiệm S5 thật.

## Docker

`compose.integration.yaml` truyền `S5_CLIENT_IP` từ `LAB_CLIENT_IP`. Đây là container Client riêng, không phải IP God-View. Container Attacker có `NET_RAW`, `NET_ADMIN`, IPv4 forwarding bật sẵn và ICMP redirects tắt. Worker giữ nguyên forwarding bật sau lượt thử vì đó là trạng thái ban đầu của container.

Sau khi đồng bộ code và khi sẵn sàng khởi động lại lab, dùng quy trình build/up của dự án. Với `attacker/compose.yaml`, cần đặt rõ `S5_CLIENT_IP` cho Client trên cùng Docker network.

Bộ thử độc lập chạy ba container mới trong Docker network `internal`, không phát ARP lên Wi-Fi. Nó dùng image Target hiện có cùng Scapy trong môi trường Python để kiểm tra gói thật, HTTP, bảng ARP, Stop và Static ARP.

```bash
.venv/bin/python integration/test_s5_live.py
```

Để kiểm tra đúng image Attacker đóng gói cùng dependency, dùng các lệnh sau.

```bash
docker build -t pbl4-s5-attacker-check attacker
.venv/bin/python integration/test_s5_live.py --attacker-image pbl4-s5-attacker-check
```

Lượt kiểm thử ngày 2026-12-27 với image Attacker vừa build, chỉ cấp NET_RAW/NET_ADMIN và bật no-new-privileges, đã xác nhận cả ba trường hợp.

| Trường hợp | Quan sát trên Target | HTTP thành công trong lúc kiểm tra |
| --- | --- | --- |
| L1 tắt, kết thúc tự nhiên | MAC đổi sang Attacker, rồi trở lại Client | 24 |
| L1 tắt, dừng bằng SIGTERM | MAC đổi sang Attacker, rồi trở lại Client | 13 |
| Static ARP bật | MAC Client và `PERMANENT` giữ nguyên | 26 |

Cả ba lượt trả lại đúng trạng thái forwarding và luật FORWARD ban đầu. File pcap và JSON đo được nằm trong `integration/.artifacts/pbl4-s5-test-ad9d387348/`. Đây là bằng chứng Docker của lượt kiểm thử đó. Ba máy qua hotspot chưa được thử nghiệm. Wireshark có thể cảnh báo Duplicate IP nhưng điều này phụ thuộc các gói nó quan sát được, không phải tiêu chí bắt buộc để kết luận.

Thiết lập `ip_forward` có tác động tới cấu hình chuyển tiếp theo interface. Worker lưu/khôi phục các giá trị forwarding và redirect liên quan theo [tài liệu Linux](https://docs.kernel.org/networking/ip-sysctl.html).

Bộ đếm luật FORWARD của Attacker tăng trong cả lượt L1 tắt và lượt dừng giữa chừng. Số gói quan sát được được lưu ở trường `forwarded_packets_observed` của `results.json`.
