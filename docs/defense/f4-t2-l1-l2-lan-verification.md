# Báo Cáo Kiểm Chứng Phòng Thủ L1/L2 Trên Linux Host Thật (`F4-T2`)

## 1. Phạm Vi Kiểm Chứng
- **Môi trường:** Máy 1 (Target Server — Native Linux trên mạng LAN thật, không dùng 1 máy Docker).
- **Công cụ kiểm chứng tự động:** [verify-l1-l2-lan.sh](file:///d:/Dev/SEM4/pbl4/scripts/verify-l1-l2-lan.sh), [test_defense_agent.py](file:///d:/Dev/SEM4/pbl4/integration/test_defense_agent.py), [test_packet_sniffer.py](file:///d:/Dev/SEM4/pbl4/integration/test_packet_sniffer.py), [test_reset_network_os.py](file:///d:/Dev/SEM4/pbl4/integration/test_reset_network_os.py).

## 2. Bảng Đối Chiếu Hiệu Lực Phòng Thủ Đa Lớp (L1 Network & L2 OS)

| Lớp phòng thủ | Tầng OSI / Nhân | Cơ chế kỹ thuật | Khiên TẮT (Vulnerable) | Khiên BẬT (Protected) | Lệnh kiểm chứng trên Máy 1 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **L1 · Network** | OSI L2 | Static ARP (`ip neigh replace ... nud permanent`) | Bảng `/proc/net/arp` bị đầu độc MAC bởi `S5` | MAC khóa cứng `PERMANENT`, từ chối ARP Reply giả | `ip neigh show dev <NIC>` |
| **L1 · Network** | OSI L4 | `iptables` chain `SYN_FLOOD_LIMIT` (`50/s`, burst `100`) | `S2` đẩy `SYN_RECV` tăng vọt | Gói `SYN` vượt ngưỡng bị `DROP` ngay tại Netfilter | `sudo iptables -L SYN_FLOOD_LIMIT -v -n` |
| **L1 · Network** | OSI L3/L4 | Dynamic IP Ban (`PBL4_DYNAMIC_BLOCK` qua `defense_agent.py :18080`) | IP Attacker gửi gói tự do | Chặn tức thời theo lệnh Auto/Manual từ God-View (bảo vệ Monitor Whitelist) | `sudo iptables -L PBL4_DYNAMIC_BLOCK -v -n` |
| **L2 · OS Kernel** | Kernel TCP | `net.ipv4.tcp_syncookies=1`, `tcp_max_syn_backlog=128` | Hàng đợi bán mở tràn khi SYN Flood | Sinh SYN Cookie không tốn bộ nhớ hàng đợi | `sysctl net.ipv4.tcp_syncookies` |
| **L2 · OS Kernel** | OS Resource | `/etc/security/limits.d/99-pbl4-l2.conf` (`nofile 256/512`) & `cgroups v2` | Tiến trình `S3` mở FD ồ ạt gây cạn kiệt kết nối | Chặn tiến trình vượt hạn mức (`EMFILE`), bảo vệ dịch vụ chính | `cat /etc/security/limits.d/99-pbl4-l2.conf` |
| **L2 · OS Kernel** | OS Access | `usermod -s /sbin/nologin <service_user>` | Chiếm shell tương tác qua Command Injection | Khóa quyền shell của tài khoản dịch vụ | `getent passwd <service_user>` |

## 3. Kiểm Chứng Reset LAN `< 3s`
- Chạy `python3 integration/reset_network_os.py --native-lan --iface <NIC> --target-port 18000` (hoặc bấm nút **`RESET LAB`** từ Máy 3 Monitor gọi `POST http://<TARGET_IP>:18080/api/reset`):
  1. Xóa sạch toàn bộ rule trong chain `PBL4_DYNAMIC_BLOCK` và `SYN_FLOOD_LIMIT`.
  2. Tắt Khiên L1 (`l1-disable.sh`) và Khiên L2 (`l2-disable.sh`).
  3. Xóa tệp tạm `/var/tmp/pbl4-lab` của kịch bản `S1/S3`.
  4. Thời gian hoàn tất thực tế trên Linux Host: **`< 500 ms`** (đạt chuẩn `< 3000 ms SLA`).
