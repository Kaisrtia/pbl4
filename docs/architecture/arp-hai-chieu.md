# S2 hai chiều và khôi phục từng endpoint

Bản cập nhật ngày 28/12/2026 mở rộng worker S2 cho cả Target và Client của cặp IP được cấu hình. Giới hạn thời gian vẫn là 1–15 giây, mặc định 8 giây. Không thêm endpoint hay thay đổi gateway.

Khi hai bảng ARP đều chấp nhận cập nhật, đường đi dự kiến là Client → Attacker → Server cho request và Server → Attacker → Client cho response. Việc chấp nhận còn phụ thuộc neighbor table và môi trường LAN thực tế.

| Bên nhận ARP | Ánh xạ giả được gửi trong phiên | Ánh xạ đúng gửi khi khôi phục |
| --- | --- | --- |
| Server | IP Client → MAC Attacker | IP Client → MAC Client |
| Client | IP Server → MAC Attacker | IP Server → MAC Server |

Trong [arp_spoof.py](../../attacker/scripts/arp_spoof.py), `run()` tạo hai cặp frame `forged` và `restored`, được đánh dấu `target` và `client`. Mỗi vòng gửi lần lượt tới hai bên, có kiểm tra Stop trước từng lần gửi.

`Forwarding` cài hai rule `FORWARD` theo đúng cặp IP, interface và MAC nguồn tương ứng. Cả hai rule được chuẩn bị xong trước khi gửi ARP giả. Nếu tạo hoặc kiểm tra rule thứ hai thất bại, worker cố dọn cả các rule đã thử tạo và khôi phục sysctl.

Mỗi endpoint được đánh dấu đã tác động trước khi gọi gửi frame. Điều này bao phủ trường hợp lời gọi báo lỗi nhưng frame có thể đã ra mạng. Khi kết thúc, bị Stop hoặc lỗi, nhánh `finally` gửi tối đa 6 lượt khôi phục cho từng endpoint đã được thử gửi. Hai bên được khôi phục xen kẽ trong cùng một vòng, cách các vòng 0,25 giây. Forwarding được giữ trong giai đoạn đó rồi mới trả cấu hình mạng về giá trị ban đầu.

Nếu Stop đến sau frame đầu và trước frame thứ hai, chỉ phía đã tác động được gửi khôi phục. Nếu gửi tới Client lỗi sau khi đã thử gửi, cả hai phía đều được xử lý khôi phục. Một bên khôi phục lỗi không ngăn worker thử khôi phục bên còn lại.

| Trường kết quả | Cách đọc |
| --- | --- |
| `arp_mode` | `BIDIRECTIONAL` |
| `send_calls_by_endpoint.target` | Số lần gửi gói giả tới Server thành công |
| `send_calls_by_endpoint.client` | Số lần gửi gói giả tới Client thành công |
| `restore_send_calls_by_endpoint.target` | Số lần gửi khôi phục tới Server thành công |
| `restore_send_calls_by_endpoint.client` | Số lần gửi khôi phục tới Client thành công |
| `send_calls_succeeded` | Tổng số gửi thành công của hai phía |
| `restore_send_calls_succeeded` | Tổng số gửi khôi phục thành công, bình thường là 12 |
| `cleanup_errors` | Có `arp_restore_target` hoặc `arp_restore_client` nếu không gửi khôi phục thành công lần nào cho phía đó |
| `cleanup_pending` | Worker phát hiện phần dọn dẹp chưa hoàn tất |
| `target_cache_verified`, `client_cache_verified` | Vẫn là `false`, worker không đọc trực tiếp hai bảng ARP |

Các bộ đếm đo lời gọi gửi ở Attacker. Chúng chưa xác nhận endpoint nhận hoặc chấp nhận thông tin khôi phục. `forwarding_path_verified` giữ nghĩa cũ là observer đã thấy gói từ Target phù hợp điều kiện kiểm tra. Giá trị đó không chứng minh cả hai chiều đã được nhận ở đầu cuối.

Khi demo, cần đối chiếu ánh xạ Server → Client trên Server và Client → Server trên Client trước, trong và sau phiên. Loot có thể hiển thị HTTP hai chiều nếu luồng tương ứng thực sự qua Attacker. Observer hiện tại không thực hiện tái lắp đầy đủ TCP stream.

**Giới hạn khiên L1 cần trình bày rõ**

`integration/lan_defense.py` hiện ghim IP Client với MAC đúng trên Server. Bản cập nhật S2 này không cài thêm agent hay Static ARP trên Windows Client. Vì vậy, khi bật L1, Server có thể giữ được ánh xạ đúng trong khi Client vẫn bị đổi ánh xạ tới Server. Chỉ dựa vào nhãn `BLOCKED` trên God-View sẽ không đủ để kết luận cả hai đầu được bảo vệ.

Đây là thay đổi về phạm vi tác động của S2, cần đánh giá phòng thủ theo từng endpoint. Cơ chế tự khôi phục cũng phụ thuộc worker còn được chạy nhánh `finally`. Mất điện hoặc `SIGKILL` có thể làm nhánh đó không thực thi. Sau khi Stop, cần chờ worker kết thúc dọn dẹp và đối chiếu bảng ARP thực tế.

**Kiểm chứng**

Các kiểm thử offline trong [test_arp_spoof.py](../../attacker/tests/test_arp_spoof.py) kiểm tra frame của hai phía, hai rule forwarding, rollback khi thiết lập thất bại, Stop giữa hai lần gửi, lỗi gửi Client và lỗi khôi phục riêng Client. Các thao tác gửi gói và sửa mạng đều dùng mock, listener được vô hiệu hóa. Chưa chạy xác nhận trên LAN thật của nhóm.
