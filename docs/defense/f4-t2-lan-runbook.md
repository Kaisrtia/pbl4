# Vận hành phần mạng và hệ điều hành TV2 trên ba máy

> Máy 2 chạy giao diện mô phỏng S1–S6. Máy 1 chạy một bộ agent TV2. Máy 3 điều khiển qua God-View và dùng `--lan` khi chỉ cần đặt lại phần TV2. PR #37 đã gỡ các dịch vụ trùng của #34.

Dùng LAN lab riêng có ba IPv4 cùng subnet. Ví dụ dưới đây dùng Máy 1 `192.168.88.10`, Máy 2 `192.168.88.20`, Máy 3 `192.168.88.30`. Thay cả ba địa chỉ theo LAN được cấp. Chạy lệnh từ thư mục gốc dự án. Không dùng mạng công cộng. API TV1 hiện không ký lệnh. Agent chỉ nhận kết nối từ IP Máy 3, giới hạn IP có thể chặn ở Máy 2 và kiểm tra whitelist trước khi chặn. Giới hạn IP không xác thực được danh tính người điều khiển God-View.

## Tự kiểm tra trên một máy Linux trước buổi ghép máy

Cần Node 22+, Python 3.11+, libpcap và header phát triển, trình biên dịch C++, iproute2, iptables, util-linux, curl, openssl và quyền tạo user/network namespace không đặc quyền. Máy 1 cần cùng phiên bản God-View và schema với nhóm từ PR #33 trở đi. Cài phụ thuộc trong môi trường riêng.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r integration/requirements-packets.txt
for app in god-view/backend target-app/server attacker; do
  npm --prefix "$app" ci
  npm --prefix "$app" run build
done
VERIFY_F4_ALL=1 PYTHON="$PWD/.venv/bin/python" integration/check_lan_isolated.sh
```

Script tạo ba network namespace tạm, dùng SQLite tạm, gọi endpoint sức khỏe và kiểm tra số gói DROP. Một sự kiện RST **giả lập** được đưa vào God-View tạm để thử luật tự chặn. Bài thử kiểm tra rule có sẵn còn nguyên, MAC không đổi, ARP trở về động và vòng mô phỏng dừng sau reset. Phải thấy `PASS · LAN cô lập`. Với `VERIFY_F4_ALL=1`, script còn chạy bài kiểm tra của nhóm trong chính các namespace đó, kết quả mong đợi là `6/6 CHECKS`. Bài TV2 kiểm tra riêng `agent_synced`, ARP, rule SYN và giới hạn file thực của Node. Khi lỗi, xem thư mục log tạm được in ra. Nếu hệ điều hành chặn unshare, dừng phép thử. Không chạy từng đoạn lệnh mạng của script trên host.

## Mở ba máy

1. **Máy 3** chạy PowerShell theo launcher của TV1. Mở `http://192.168.88.30:4000`, vào **LAN CONFIG**, kiểm tra IP, URL Target Agent cổng 18080 và Monitor Whitelist có Máy 3. Để Auto-Mitigation tắt khi đo kết nối ban đầu.

   ```powershell
   .\scripts\start-monitor-win.ps1 -TargetIp 192.168.88.10 -AttackerIp 192.168.88.20 -MonitorIp 192.168.88.30
   ```

2. **Máy 2** dùng bản đã build từ thư mục attacker. Giao diện mô phỏng chiếm cổng 19090, nên dừng controller cũ nếu nó đang dùng cổng đó.

   ```bash
   DEMO_IP=192.168.88.20 GODVIEW_IP=192.168.88.30 node attacker/dist/demo.js
   ```

   Mở `http://192.168.88.20:19090` trên Máy 2. Bấm **Bắt đầu**, chọn **Tốc độ**, **Tạm dừng** rồi tiếp tục. Mỗi cảnh kéo dài 6 giây ở 1×. Có thể đóng tab và mở lại. Máy 3 có thể mở cùng URL để xem và bấm **Bắt đầu** hoặc tiếp tục. Chỉ Máy 2 được tạm dừng, đổi tốc độ và đặt lại từ giao diện demo. Lệnh reset từ God-View vẫn dừng được vòng lặp. Vòng này chỉ minh họa S1–S6, không gọi worker hoặc tạo sự kiện SIEM. Vì thế Attack Event Stream có thể là UNKNOWN.

3. **Máy 1** build ElectroShop theo hướng dẫn TV3. Với Linux có systemd user session, chạy Target đã build bằng lệnh dưới đây. Launcher dùng cổng Monitor 4000 và giới hạn riêng cho tiến trình ứng dụng.

   ```bash
   integration/start_limited_target.sh --host 192.168.88.10 --lan-ip 192.168.88.10 --godview-ip 192.168.88.30
   ```

   Chế độ user giữ nguyên shell tài khoản. Để kiểm tra `nologin`, quản trị viên Máy 1 có thể dùng riêng mẫu `integration/pbl4-target.service` thay launcher user. Mẫu cần bản build và dependencies trong `/opt/pbl4`, Node ở `/usr/bin/node`, systemd hỗ trợ DynamicUser và phân giải người dùng động. File riêng `/etc/pbl4/target.env` do quản trị viên quản lý cần cấu hình HOST, TARGET_LAN_IP, GODVIEW_TELEMETRY_URL và các biến bảo mật theo yêu cầu TV3. Giữ dữ liệu ghi trong `/var/lib/pbl4-target`. Đọc trạng thái từ cùng bản cài và tài khoản có quyền đọc procfs của dịch vụ. Không đổi shell tài khoản cá nhân.

4. **Máy 1** chạy các agent ở ba terminal. Dùng tài khoản lab đã có quyền quan sát Target cho libpcap và quyền quản lý firewall cho Defense Agent. Không cấp quyền đặc biệt cho Node hay Máy 2. Đặt biến sau ở mỗi terminal. Xác nhận MAC của Máy 3 trực tiếp với người vận hành Máy 3 trên đúng interface LAN.

   ```bash
   lab=(--target-ip 192.168.88.10 --peer-ip 192.168.88.20 --godview-ip 192.168.88.30)
   ```

   **Terminal A** gửi mẫu CPU/RAM host và FD, cây tiến trình Node của Target mỗi 5 giây.

   ```bash
   python3 integration/lan_agent.py --godview-ip 192.168.88.30
   ```

   **Terminal B** bật Defense Agent. Gán `MONITOR_MAC` bằng MAC tin cậy. Agent chỉ ghim mục ARP động đang khớp. Nếu thiếu `--monitor-mac`, agent vẫn xử lý chặn IP nhưng từ chối xác nhận bật đầy đủ L1.

   ```bash
   python3 integration/lan_defense.py "${lab[@]}" --syn-filter --monitor-mac "${MONITOR_MAC:?Cần MAC Máy 3}"
   ```

   **Terminal C** đọc metadata từ interface có IP Target. Khi đổi địa chỉ LAN, reset cấu hình cũ trước, cập nhật LAN CONFIG và khởi chạy lại các agent với IP mới.

   ```bash
   .venv/bin/python integration/lan_packets.py "${lab[@]}"
   ```

## Xác minh hai nút phòng thủ

Trong God-View, bật rồi tắt từng lớp riêng biệt. Kiểm tra trường `agent_synced` trong phản hồi HTTP của `/api/defense/toggle`. Nếu dùng Socket.IO, đối chiếu trực tiếp trên Máy 1. Trạng thái hiển thị của God-View có thể đổi khi agent từ chối lệnh.

- **L1** quản lý rule SYN và ghim MAC tin cậy của Máy 3. Tắt L1 giữ nguyên danh sách chặn IP thủ công và các mục ARP tĩnh đã có từ trước.
- **L2** yêu cầu `tcp_syncookies=1`, đúng một tiến trình Node chạy `dist/main.js` trong thư mục server cùng namespace và quyền đọc/điều chỉnh giới hạn của tiến trình này. Khi bật, agent áp giới hạn mềm `nofile` tối đa 1024. Khi tắt, reset hoặc dừng bình thường, agent trả lại giới hạn ban đầu nếu tiến trình và giới hạn chưa bị thay đổi bên ngoài. Nếu launcher đã đặt 1024 hoặc thấp hơn, số liệu có thể giữ nguyên.
- **Cấu hình nền** gồm giới hạn cứng, cgroup, shell nologin và sysctl do quản trị viên cấu hình. Agent không thay đổi các mục này. Dùng `--os-only` để xác minh toàn bộ cấu hình. Việc bật thành công giới hạn mềm chưa chứng minh toàn bộ cấu hình nền đạt yêu cầu.

## Đối chiếu từ Máy 1

- Chạy `python3 integration/lan_agent.py --godview-ip 192.168.88.30 --check`. Kiểm tra từng dịch vụ con. Trạng thái ONLINE của máy chưa đủ để chứng minh có gói.
- Từ trình duyệt Máy 2 mở `http://192.168.88.10:18000/api/system/health`. Trên Máy 3 chọn **PACKETS & RULES → LIVE PACKET INSPECTOR**. Đối chiếu thời gian và hai IP trên Wireshark của Máy 1 bằng bộ lọc do từng sự kiện cung cấp. Khi hệ điều hành đã có cache, có thể không xuất hiện ARP mới.
- Agent đọc tối đa 48 byte đầu khung Ethernet, IPv4 không có options, không phân mảnh. Không lưu pcap hay nội dung ứng dụng. HTTP và SSH được suy ra từ cổng đích có dữ liệu TCP. OBSERVED chỉ xác nhận đã quan sát gói. Cờ RST đơn lẻ không chứng minh phiên bị ngắt hoặc nguồn giả mạo.

| Dữ kiện | Wireshark Display Filter |
| --- | --- |
| ARP | `arp.src.proto_ipv4 == 192.168.88.20 && arp.dst.proto_ipv4 == 192.168.88.10` |
| SYN | `ip.src == 192.168.88.20 && ip.dst == 192.168.88.10 && tcp.flags.syn == 1` |
| RST | `ip.src == 192.168.88.20 && ip.dst == 192.168.88.10 && tcp.flags.reset == 1` |
| Dịch vụ HTTP | `ip.src == 192.168.88.20 && ip.dst == 192.168.88.10 && tcp.dstport == 18000 && tcp.len > 0` |
| Dịch vụ SSH | `ip.src == 192.168.88.20 && ip.dst == 192.168.88.10 && tcp.dstport == 22 && tcp.len > 0` |

- Trên Máy 3 nhập IP Máy 2, chọn **L1 iptables → BLOCK IP**. Kiểm tra `l1_synced`, thử lại URL sức khỏe từ Máy 2, đối chiếu bộ đếm của `pbl4-tv2-ban` trong `iptables -nvL INPUT` trên Máy 1. Chỉ TCP tới 22 và 18000 từ Máy 2 thuộc phạm vi chặn. Gỡ mục vừa chặn rồi xác nhận mở lại URL được. SYN filter có rule riêng `pbl4-tv2-syn`. Rule tồn tại chưa chứng minh đã vượt ngưỡng.
- Trên Máy 1 dùng `--expect shield` trước khi chặn và sau khi gỡ, `--expect blocked` trong lúc chặn, `--expect clean` sau reset. Đọc riêng từng cờ L1/L2. Mã thoát khác 0 khi có kiểm tra thiếu hoặc sai. L2 yêu cầu syncookies bằng 1, nofile 1024/1024, 1 CPU, RAM 512 MiB, 128 tác vụ, UID khác root có shell nologin.

```bash
python3 integration/lan_status.py "${lab[@]}" --monitor-mac "$MONITOR_MAC" --expect shield
python3 integration/lan_status.py --os-only
```

## Reset và dừng

**RESET LAB** của God-View tác động cả dữ liệu thử nghiệm ElectroShop. Khi chỉ cần reset TV2, chạy trên Máy 3 với Python 3.11+ trong cùng checkout.

```powershell
python integration/reset_network_os.py --lan --target-ip 192.168.88.10 --peer-ip 192.168.88.20
```

Kiểm tra `demo`, `defense`, `success` cùng đúng và `duration_ms < 3000`. Đối chiếu thêm `--expect clean` và bảng ARP thực trên Máy 1. Reset riêng giữ nguyên lịch sử God-View, L3 và tiến trình Node. Vòng mô phỏng không tạo worker con. Agent chỉ gỡ rule TV2 và trả mục ARP do chính nó ghim về động. Mục tĩnh có sẵn vẫn được giữ và cần đối chiếu với baseline. Sau khi reset, khởi động lại Defense Agent để bật lại SYN filter và ghim ARP.

Dừng các terminal bằng Ctrl+C, dừng Monitor cuối cùng. Nếu Defense Agent bị mất điện hoặc SIGKILL, bản ghi ARP và giới hạn file ban đầu trong bộ nhớ bị mất. Kiểm tra bảng láng giềng và rule có nhãn TV2 với quản trị viên trước khi chạy lại. Không xóa toàn bộ firewall hoặc bảng ARP.
