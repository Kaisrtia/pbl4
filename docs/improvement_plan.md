# Tổng Hợp Góp Ý & Kế Hoạch Cải Thiện Dự Án (Trích xuất từ `fix_transcript.md`)

> **Nguồn:** Ghi chép buổi góp ý của giảng viên hướng dẫn (`fix.m4a` / [fix_transcript.md](file:///home/kaisrtia/Project%20Github/cybersec-visualize/fix_transcript.md))  
> **Mục tiêu:** Chuyển hóa toàn bộ nhận xét của giảng viên thành các hạng mục kỹ thuật, kịch bản demo và yêu cầu viết báo cáo cụ thể để hoàn thiện đồ án **PBL4 (`cybersec-visualize`)** trước khi bảo vệ hội đồng.

---

## 1. Đánh Giá Tổng Quan Từ Giảng Viên

- **Điểm đạt (Cần giữ và phát huy):**
  - **Ý tưởng tốt:** Xây dựng một hệ thống **Monitor (giám sát tập trung)** quan sát và phòng thủ các dạng tấn công ở 3 mảng (Mạng, Hệ điều hành, Ứng dụng) trong môi trường mạng LAN.
- **Vấn đề nghiêm trọng (Cần sửa triệt để):**
  - **Cách triển khai kỹ thuật và demo chưa đạt:** Vẫn phụ thuộc vào 1 máy chạy Docker, giải thích còn mang tính "giả lập API", chưa thể hiện rõ cơ chế bắt/đọc gói tin và tầng đánh chặn thực tế.
  - **Báo cáo viết chưa đạt chuẩn học thuật:** Sai mẫu (form) giảng viên giao, viết theo kiểu môn Phân tích thiết kế hệ thống (PTTKHT) / Công nghệ phần mềm, thiếu phần cốt lõi (**Phương pháp đề xuất** và **Kết quả thực nghiệm**), thiếu trích dẫn và sai định dạng.
  - **Cảnh báo từ giảng viên:** Nếu giữ nguyên hiện trạng lên hội đồng sẽ có nguy cơ **không đạt (nợ môn)**.

---

## 2. Yêu Cầu Cải Thiện Về Môi Trường Triển Khai & Demo (Hệ Thống 3 Máy Thật)

| Hạng mục | Hiện trạng bị góp ý | Yêu cầu cải thiện |
| :--- | :--- | :--- |
| **Hạ tầng chạy Demo** | Chạy toàn bộ 4 container Docker trên 1 máy, máy còn lại chỉ mở giao diện xem. | **Không dùng 1 máy Docker khi báo cáo.** Triển khai chạy trực tiếp trên **3 máy thật** kết nối cùng mạng LAN (mỗi thành viên phụ trách 1 máy). |
| **Vai trò 3 máy** | Chưa tách biệt rõ luồng tấn công vật lý giữa các máy. | **Máy 1 (Target Server):** Chạy ứng dụng web/CSDL/dịch vụ đích.<br>**Máy 2 (Attacker):** Gửi lưu lượng tấn công sang Máy 1.<br>**Máy 3 (Monitor / God-View):** Đặt ở **vị trí giữa** khi bảo vệ để hội đồng quan sát trực quan toàn cảnh. |
| **Cơ chế Monitor** | Giải thích chưa thuyết phục về việc tại sao máy thứ 3 quan sát được 2 máy kia. | Làm rõ kiến trúc thu thập dữ liệu: Máy Monitor nhận telemetry/log từ Agent cài trên Target (và/hoặc bắt gói tin trên mạng LAN/Gateway) để phân tích và hiển thị thời gian thực. |
| **Kịch bản chạy khi bảo vệ** | Chạy rời rạc từng thao tác đơn lẻ. | Xây dựng **kịch bản tấn công liên tục (continuous simulation)** chạy nền từ máy Attacker sang máy Target (luân phiên nhiều kiểu tấn công), để màn hình Monitor ở giữa cập nhật real-time các luồng tấn công, cảnh báo và hành động chặn giống trung tâm SOC thực tế. |

---

## 3. Yêu Cầu Cải Thiện Về Kỹ Thuật Bắt Gói Tin, Phát Hiện & Phòng Thủ

### 3.1. Bắt & Phân tích gói tin thực tế (Không chỉ giả lập qua API)
- **Vấn đề:** Khi được hỏi, nhóm trả lời *"tất cả đều giả lập là dùng API tấn công qua"* và *"chặn ở tầng ứng dụng"*. Giảng viên nhắc đây là đồ án liên quan chặt chẽ tới kiến thức **Mạng máy tính (mô hình 7 tầng OSI)**.
- **Cần làm:**
  - Sử dụng / trình diễn công cụ và cơ chế **bắt gói tin mạng (Packet Capture)** thực tế như **Wireshark**, `tcpdump`, `libpcap` hoặc `Scapy` để chứng minh hệ thống đọc được giao thức và gói tin thật (ARP, TCP flags, HTTP payload...).
  - Làm rõ quy trình **"Đọc → Phân tích → Đánh chặn"**: Phải đọc gói tin / thông số hệ thống trước, đối chiếu điều kiện để phân biệt lưu lượng hợp lệ với lưu lượng tấn công rồi mới quyết định chặn hay cho qua.
  - Không nhầm lẫn giữa **chặn giữa đường để đọc/log (intercept)** và **chặn loại bỏ gói tin/IP (block/drop)**.

### 3.2. Xác định rõ Tầng Đánh Chặn & Tính Chất Đa Lớp (Defense-in-Depth)
- Làm rõ trên mô hình mạng **mỗi cơ chế phòng thủ đang chặn ở tầng nào**:
  - **Tầng Mạng / Giao vận (L2–L4 / Gateway):** Lọc gói tin, chặn IP, chống ARP Spoofing / TCP RST / SYN Flood (ví dụ: `iptables`, Static ARP).
  - **Tầng Hệ điều hành (OS / Kernel):** Giới hạn tài nguyên, bảo vệ nhân hệ điều hành (ví dụ: `ulimit -n` cho File Descriptor, `tcp_syncookies`, kiểm soát tiến trình/shell).
  - **Tầng Ứng dụng (L7):** Bảo vệ dịch vụ web & CSDL (ví dụ: Prepared Statements, Rate Limiting, Input Sanitization).
- Thể hiện rõ tư tưởng **Phòng thủ đa lớp (Defense-in-Depth)** giống thực tế (ví dụ: cổng gateway tỉnh/trường lọc lớp ngoài; nếu mã độc/tấn công lọt qua thì các lớp hệ thống bên dưới vẫn tiếp tục phát hiện và chặn).
- **Phân biệt rạch ròi hai khái niệm** trong cả báo cáo lẫn lúc trả lời: **Đa lớp (Multi-layer Defense)** và **Đa tầng (Multi-tier / Các tầng OSI)**.

### 3.3. Tập Luật Phát Hiện (Detection Rules), AI & Cơ Chế Chặn Tự Động / Thủ Công
- **Tập luật phát hiện (Rule-based Detection):**
  - Trả lời được chính xác câu hỏi: *"Làm sao hệ thống biết đó là tấn công DDoS / SQLi / FD Exhaustion / ARP Spoofing?"*
  - Định nghĩa rõ **ngưỡng (threshold), dấu hiệu (signature) và công thức/luật nhận diện** cho từng loại tấn công (ví dụ: tỷ lệ `FD hiện tại / FD tối đa`, số gói `SYN_RECV`/giây, mẫu chuỗi SQLi, thay đổi bất thường trong bảng ARP hoặc cờ TCP `RST`).
- **Làm rõ vấn đề tích hợp AI:**
  - Hiện tại nhóm **chưa dùng AI**. Cần thống nhất dứt khoát:
    - *Phương án khuyến nghị:* Làm thật chặt chẽ và khoa học theo hướng **Rule-based Detection** (có ngưỡng, luật, thực nghiệm đo đạc rõ ràng), đưa AI/ML vào mục **Hướng phát triển** (tránh hứa hẹn mơ hồ trên slide/báo cáo khi chưa cài đặt).
    - *Nếu quyết định tích hợp AI:* Phải có tập dữ liệu, mô hình, quy trình huấn luyện/suy luận và chỉ số đánh giá (Accuracy/Precision/Recall/Latency) thực sự.
- **Kết hợp 2 chế độ phản ứng trên Monitor:**
  1. **Tự động chặn (Auto-Mitigation):** Khi rule phát hiện tấn công vượt ngưỡng, hệ thống tự động kích hoạt luật chặn IP/gói tin hoặc bật lớp phòng thủ.
  2. **Thủ công (Manual Control):** Quản trị viên quan sát trên màn hình Monitor có quyền chủ động bấm **chặn IP kẻ tấn công** hoặc bật/tắt khiên phòng thủ.

---

## 4. Yêu Cầu Thu Hẹp Phạm Vi Tấn Công & Chuẩn Hóa Kịch Bản Thực Nghiệm

### 4.1. Chọn lọc trọng tâm — Làm sâu thay vì làm rộng
- 3 mảng **Mạng (Network) – Hệ điều hành (OS) – Ứng dụng (Application)** rất rộng; mỗi mảng có hàng chục kiểu tấn công.
- **Chỉ đạo của giảng viên:** **Mỗi mảng chỉ cần chọn 1 hình thức tấn công tiêu biểu (tối đa 1–2 hình thức)** để nghiên cứu **thật sâu nguyên lý, cấu trúc gói tin, rule phát hiện và cơ chế phòng thủ**, đảm bảo cả 3 thành viên đều giải thích trôi chảy bản chất kỹ thuật.

### 4.2. Dịch vụ đích phải tương ứng thực tế với kịch bản tấn công
- Máy Target phải cài và chạy **ứng dụng/dịch vụ thật** có thành phần mà đòn tấn công nhắm tới:
  - **Tấn công Ứng dụng (ví dụ: SQL Injection):** Máy Target phải chạy Web Server + Hệ quản trị CSDL SQL thật và có truy vấn lỗi (nếu chọn XSS thì phải có Front-end Web hiển thị dữ liệu đầu vào).
  - **Tấn công Mạng (ví dụ: ARP Spoofing / TCP RST):** Phải có phiên kết nối thực tế giữa Client và Server để chứng minh gói tin giả mạo làm ngắt/chuyển hướng phiên.
  - **Tấn công Hệ điều hành (ví dụ: File Descriptor Exhaustion / Reverse Shell):** Phải chỉ rõ cơ chế giới hạn `FD` trên Linux và chứng minh khi `FD` cạn kiệt thì người dùng hợp lệ khác không thể kết nối vào server được nữa.

### 4.3. Xây dựng Giả Định Lỗ Hổng Hợp Lý (Threat Model)
- **Câu hỏi hội đồng hay đặt ra:** *"Tại sao tấn công vào hệ thống dễ như vậy?"*
- **Cách xây dựng kịch bản để trả lời thuyết phục:**
  - Nêu rõ bối cảnh giả định trong bài toán: Hệ thống mục tiêu tồn tại **sơ suất của quản trị viên / lỗi cấu hình (misconfiguration)** như mở cổng dịch vụ chưa kiểm soát, chưa giới hạn tài nguyên OS, hoặc mã nguồn ứng dụng còn lỗi chưa vá (*"nhà mở cửa thoáng thì trộm mới vào được"*).
  - Sau đó, kịch bản chứng minh giá trị của giải pháp: Khi **chưa bật phòng thủ đa lớp** → hệ thống bị xâm nhập/quá tải; khi **bật phòng thủ đa lớp & Monitor** → phát hiện và ngăn chặn kịp thời.

---

## 5. Yêu Cầu Viết Lại Báo Cáo Theo Chuẩn Khoa Học (Paper-Style)

### 5.1. Thay đổi hoàn toàn cấu trúc (Bỏ khung Phân tích Thiết kế Hệ thống)
- **Loại bỏ / cắt tối đa:** Không viết theo kiểu báo cáo môn Công nghệ phần mềm / Phân tích thiết kế hệ thống (không sa đà vẽ dài dòng Use Case, biểu đồ quan hệ, biểu đồ tuần tự... — nếu cần chỉ để rất ngắn gọn ở mức minh họa phụ).
- **Tuân thủ chặt chẽ mẫu (form) giảng viên đã gửi**, bố cục tương đương cấu trúc một **bài báo khoa học (research paper)**:

| Phần trong Báo cáo | Tương đương trong Paper | Nội dung bắt buộc phải có |
| :--- | :--- | :--- |
| **Phần Mở đầu** | *Introduction* | Trình bày rõ **bài toán thực tiễn** (vì sao cần làm?), bối cảnh mạng LAN hiện nay, mục tiêu và phạm vi đề tài. Không đẩy giới thiệu đề tài vào Cơ sở lý thuyết; không viết chung chung như kể chuyện. |
| **Chương 1: Cơ sở lý thuyết** | *Background / Related Work* | Trình bày các nền tảng kỹ thuật trực tiếp phục vụ đề tài (mô hình mạng/giao thức, cơ chế tấn công đã chọn, mô hình phòng thủ đa lớp, các hướng tiếp cận/công trình liên quan). Có trích dẫn nguồn khoa học rõ ràng. |
| **Chương 2: Phương pháp đề xuất** *(Trọng tâm nhất)* | *Proposed Method* | - Kiến trúc hệ thống Monitor & Phòng thủ đa lớp trong mạng LAN.<br>- **Điểm nổi bật / Đóng góp:** So sánh hướng tiếp cận 1 lớp (hiện có) vs. đa lớp (của nhóm); chỉ rõ giải pháp hiện có làm đến đâu và nhóm cải tiến/giải quyết vấn đề gì.<br>- Phân biệt rõ **đa lớp** vs. **đa tầng**.<br>- Quy trình kỹ thuật, cơ chế thu thập gói tin/log, **tập thuật toán / rule phát hiện** và cơ chế đánh chặn ở từng lớp. |
| **Chương 3: Thực nghiệm & Kết quả** | *Experiments & Results* | - Mô tả môi trường 3 máy thật, cấu hình dịch vụ đích, giả định lỗ hổng và kịch bản tấn công.<br>- **Kết quả chạy thực tế** (ảnh chụp màn hình, bảng số liệu đo đạc trước/sau khi bật phòng thủ, tỷ lệ phát hiện/chặn, gói tin bắt được trên Wireshark, log hệ thống).<br>- Đánh giá kết quả, hạn chế và hướng phát triển. |

### 5.2. Chuẩn hóa Trích dẫn & Định dạng Văn bản
- **Tài liệu tham khảo & Trích dẫn (Citations):**
  - Mọi khái niệm, số liệu, định nghĩa và **đặc biệt là tất cả hình ảnh tham khảo từ bên ngoài** đều phải ghi rõ nguồn trích dẫn trong bài và liệt kê đầy đủ trong mục **Tài liệu tham khảo**.
- **Quy chuẩn trình bày (Formatting):**
  - **Ngắt trang khi sang chương mới** (mỗi chương bắt đầu ở đầu một trang mới).
  - **Căn giữa (Center)** đúng quy định cho hình ảnh, tên hình, bảng biểu; căn lề đồng nhất, không thụt lề lộn xộn.
  - **Phân cấp tiêu đề (Heading Hierarchy) nhất quán:** Phân biệt rõ mục cha và mục con (ví dụ: nếu thẳng lề thì mục cha in **đậm**, mục con in ***đậm nghiêng*** hoặc kiểu định dạng phân cấp thống nhất xuyên suốt toàn văn bản).

---

## 6. Đối Chiếu Với Hiện Trạng Dự Án (`cybersec-visualize`) & Kế Hoạch Hành Động

Đối chiếu giữa góp ý của giảng viên và mã nguồn hiện có trong repo ([README.md](file:///home/kaisrtia/Project%20Github/cybersec-visualize/README.md)):

| Khoảng cách (Gap) cần xử lý | Hành động cụ thể trên dự án `cybersec-visualize` | Phụ trách gợi ý |
| :--- | :--- | :--- |
| **1. Chạy 1 máy Docker → 3 máy thật LAN** | Hiện mới có Docker 4-node và runbook 2 máy hotspot ([demo-two-machines-hotspot.md](file:///home/kaisrtia/Project%20Github/cybersec-visualize/docs/runbooks/demo-two-machines-hotspot.md)). Cần tạo cấu hình & runbook triển khai **3 máy thật (Target / Attacker / God-View)** chạy trực tiếp không bọc toàn bộ trên 1 máy Docker; test thông mạng LAN thực tế giữa 3 laptop. | Cả nhóm (TV2 chủ trì mạng LAN) |
| **2. Quá nhiều kịch bản (11 kịch bản S1–S6 + 5 L7)** | Chọn **3 kịch bản mũi nhọn** làm demo chính và viết sâu trong báo cáo (ví dụ: **Mạng:** ARP Spoofing hoặc TCP RST / SYN Flood; **OS:** FD Exhaustion `lsof`; **Ứng dụng:** SQL Injection trên ElectroShop + SQLite). Các kịch bản còn lại giữ ở mức phụ trợ/mở rộng. | Cả nhóm thống nhất |
| **3. Chưa thể hiện bắt gói tin thật & cơ chế Rule/Auto-block** | - Chuẩn bị minh chứng bắt gói tin thật bằng **Wireshark / `tcpdump`** cho kịch bản Mạng & Ứng dụng (kết hợp phân tích gói tin vào báo cáo và demo).<br>- Bổ sung/làm rõ **bảng Rule phát hiện** (ngưỡng cụ thể) trong God-View Backend.<br>- Bổ sung chế độ **Tự động chặn (Auto-block IP / Auto-enable Shield)** song song với nút chặn IP / bật khiên thủ công trên giao diện God-View.<br>- Thêm script **chạy kịch bản tấn công liên tục (Demo Loop)** trên máy Attacker để trình chiếu real-time trên màn hình Monitor đặt ở giữa. | TV1 (God-View Auto-block & UI)<br>TV2 (Packet capture & Attack loop)<br>TV3 (L7 rules & Target service) |
| **4. Hiểu sai khi trả lời hội đồng** | Hiện tại code thực tế đã có Scapy, `iptables`, `ulimit`, `lsof`, ElectroShop + SQLite, nhưng lúc báo cáo thành viên lại trả lời là *"tất cả giả lập dùng API"* và *"chặn ở tầng ứng dụng"*. Cần **tổ chức buổi review chéo trong nhóm** để cả 3 thành viên nắm chắc cơ chế tầng L1 (Network), L2 (OS), L3 (App) và giải thích đúng bản chất dự án. | Cả nhóm (TV1, TV2, TV3) |
| **5. Viết lại báo cáo theo form giảng viên** | Dựng lại toàn bộ báo cáo theo đúng form thầy gửi: **Mở đầu → Ch.1 Cơ sở lý thuyết → Ch.2 Phương pháp đề xuất (trọng tâm) → Ch.3 Thực nghiệm & Kết quả (3 máy thật + số liệu + Wireshark + ảnh God-View)**. Rà soát sạch lỗi format, ngắt trang chương, phân cấp heading và bổ sung đầy đủ trích dẫn nguồn/hình ảnh. | Cả nhóm (chia theo chương & rà soát chung) |

---

## 7. Checklist Rà Soát Trước Khi Lên Hội Đồng

- [ ] **Hạ tầng 3 máy thật:** Đã chạy thử thông suốt 3 laptop trên cùng mạng LAN (Máy 1: Target ElectroShop + dịch vụ OS; Máy 2: Attacker; Máy 3: God-View Monitor đặt ở giữa), không dùng 1 máy Docker.
- [ ] **Kịch bản tấn công liên tục:** Đã có script chạy vòng lặp tấn công tự động nối tiếp nhau để hội đồng thấy luồng tấn công và chặn real-time.
- [ ] **Minh chứng gói tin thật:** Có mở/chụp **Wireshark** (hoặc `tcpdump`) chứng minh gói tin thật đi qua mạng LAN chứ không phải giả lập API.
- [ ] **Tập Rule & Cơ chế chặn:** Trình bày rõ ràng bảng luật phát hiện cho từng tầng, demo được cả **chặn tự động** và **chặn thủ công** (chặn IP / bật khiên).
- [ ] **Giả định lỗ hổng:** Đã chuẩn bị sẵn phần giải thích hợp lý về bối cảnh misconfiguration / lỗ hổng trên Target.
- [ ] **Báo cáo đạt chuẩn:** Đúng form giảng viên, cấu trúc kiểu paper, nổi bật **Chương 2 — Phương pháp đề xuất**, đầy đủ **Kết quả thực nghiệm**, đủ tài liệu tham khảo & nguồn hình ảnh, chuẩn format (ngắt trang, căn lề, phân cấp tiêu đề).
- [ ] **Đồng bộ kiến thức nhóm:** Cả 3 thành viên đều giải thích nhất quán khái niệm **đa lớp vs. đa tầng**, kiến trúc 3 máy và nguyên lý từng tấn công/phòng thủ đã chọn.
