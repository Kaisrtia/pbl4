# Nghiên Cứu Chuyên Sâu Cơ Chế Tấn Công và Phòng Thủ SSH Server (Kịch Bản S1) trong Dự Án PBL4

> **Phạm vi đối chiếu:** Nhánh `develop-2`, commit `805ea45` (ngày 28/12/2026).  
> **Phương pháp nghiên cứu:** Đọc trực tiếp toàn bộ mã nguồn thực thi (Attacker Controller, Python SSH Worker, Target OpenSSH/Docker, Target LAN Agents, God-View SIEM Backend/Frontend) và kiểm chứng bằng bộ kiểm thử tự động offline (`51/51` test đạt).  
> **Tài liệu liên quan:** [giai-thich-arp-va-khien-network.md](giai-thich-arp-va-khien-network.md), [arp-hai-chieu.md](arp-hai-chieu.md), [layer2-os-defense.md](../defense/layer2-os-defense.md), [target-contract.md](../api/attacker/target-contract.md).

---

## Tóm tắt điều hành (Executive Summary)

Trong phiên bản hiện tại của dự án PBL4 (`develop-2`), hệ thống demo tập trung vào **3 kịch bản tấn công thật**: **S1 (SSH tới máy server)**, **S2 (ARP Spoofing hai chiều)** và **S3 (DDoS tầng ứng dụng L7)**. Trong đó, **S1** không còn dùng endpoint HTTP giả lập mà thực thi **kết nối SSHv2 & SFTP thật** qua thư viện `paramiko` tới tiến trình `sshd` cổng TCP `22` trên Target Server, định danh hệ điều hành (`uid`/`gid`/`hostname`), dò và **đọc tệp thật qua SFTP**, tính mã băm SHA-256 và giữ phiên có thể hủy tức thì.

Nghiên cứu mã nguồn cho thấy **4 phát hiện kỹ thuật cốt lõi** cần nắm vững khi vận hành, nâng cấp hoặc bảo vệ đồ án:

1. **Bản chất tấn công S1 là Post-Authentication Access & SFTP Exfiltration, không phải Brute-force:** Worker dùng khóa công khai Ed25519/RSA (hoặc 1 tệp mật khẩu cấu hình sẵn) để mô phỏng tình huống kẻ tấn công đã có thông tin xác thực hợp lệ, sau đó truy cập hệ thống, thực thi Python qua kênh `exec` và trích xuất tệp qua `internal-sftp` (tối đa `16 KiB`). Đặc biệt, tham số `target_file` cho phép truyền đường dẫn tuyệt đối (như `/etc/hostname`, `~/.bashrc`...) trong phạm vi quyền đọc của user SSH.
2. **God-View phát hiện S1 qua 3 nguồn độc lập có độ tin cậy khác nhau:** (a) Sniffer `pcapy` (`lan_packets.py`) chỉ đọc 48 byte header và phân loại theo cổng đích `22` (ngay cả gói TCP `SYN` cũng kích hoạt luật `L1-SSH-001`); (b) Host Telemetry Agent (`host_agent.py`/`lan_agent.py`) đọc cây tiến trình thật `/proc` (`sshd` → `sshd-session` → `sftp-server`); (c) Dòng sự kiện tự báo cáo từ Attacker (`POST /api/events/attack`).
3. **Phát hiện quan trọng về khoảng trống kiến trúc của Khiên L2 (`L2 OS Shield`):** Dù giao diện God-View gắn nhãn Khiên L2 là *"Khiên HĐH L2 (SSH Access Control)"* và tự đánh dấu gói S1 là `DROPPED` / `SHIELD_BLOCKED` khi bật `defense.l2Os`, **mã nguồn thực thi trên Target (`lan_limits.py` trên LAN và `shield-l2.yaml` trên Docker) thực tế chỉ kiểm soát `RLIMIT_NOFILE`, `cgroups`, `www-data nologin` cho tiến trình Web Node.js và `tcp_syncookies=1` — hoàn toàn KHÔNG chặn cổng 22 và KHÔNG sửa cấu hình `sshd`**.
4. **Cơ chế chặn SSH THẬT hiện có trong dự án gồm 2 đường:**
   - **Tầng mạng (Kernel Netfilter):** Luật `iptables INPUT ... -m multiport --dports 22,18000 -j DROP` (`pbl4-tv2-ban`) do `integration/lan_defense.py` cài khi bấm **BLOCK IP** thủ công, khi bật **Auto-Mitigation (`auto_block_ip`)**, hoặc khi **Correlation Engine** leo thang đa tầng (`CORR-MULTI-L1`).
   - **Tầng dịch vụ OpenSSH:** Cứng hóa `sshd_config` (`PasswordAuthentication no`, `PermitRootLogin no`, `AllowUsers lab`, `PubkeyAuthentication yes`) và thu hồi `authorized_keys` (khiến OpenSSH từ chối ở pha UserAuth và worker trả `outcome: "BLOCKED"`).

---

## 1. Vị trí của SSH Server trong kiến trúc hiện tại

### 1.1. Sự chuyển dịch từ thiết kế ban đầu sang hiện trạng `develop-2`

Một số tài liệu cũ như [docs/attacks/attacker-s1-s4.md](../attacks/attacker-s1-s4.md) và [docs/api/attacker/target-contract.md](../api/attacker/target-contract.md) vẫn mô tả cấu trúc 6 kịch bản cũ (trong đó S1 tạo marker file trong `/home/lab/pbl4-lab` rồi reconnect, S3 là FD Exhaustion qua SSH, S4 là HTTP Data Exfiltration qua SSH). Tuy nhiên, từ commit `ffb0224` và `4e07ac8` trên nhánh `develop-2`, toàn bộ codebase đã được tinh gọn:

| Thành phần | Thiết kế cũ (tài liệu S1–S6) | Hiện trạng mã nguồn (`develop-2`, `805ea45`) |
| --- | --- | --- |
| Danh mục kịch bản (`catalog.ts`) | S1, S2 (SYN Flood), S3 (FD), S4 (Exfil), S5 (ARP), S6 (RST) | Chỉ còn **3 kịch bản**: `S1` (SSH + SFTP), `S2` (ARP Spoofing), `S3` (App DDoS L7) |
| Vai trò của `ssh_chain.py` | 5 bước: connect → `id` → tạo marker sandbox → reconnect → xóa bản sao audit | 4 bước: `1_SSH_BANNER` → `2_SSH_CONNECTED` → `3_FILE_EXTRACTED` (SFTP) → `4_SESSION_HOLD` |
| Tập luật phát hiện (`detection-rules.ts`) | Nhiều luật L1/L2/L3 | Đúng **3 luật**: `L1-SSH-001` (`L2_OS`), `L1-ARP-001` (`L1_NETWORK`), `L7-DOS-001` (`L3_APP`) |
| Cách lấy bằng chứng phía Attacker | Chỉ có JSON summary | Có thêm tab **Loot (`SFTP EXTRACTED`)** hiển thị nội dung tệp thật, SHA-256, nút Copy/Download |

### 1.2. Hai môi trường triển khai SSH Server trong dự án

Dự án vận hành Target SSH Server theo 2 mô hình khác biệt rõ rệt về mức độ cô lập và đặc quyền tài khoản:

| Tiêu chí | Mô hình 1: Docker Lab (`compose.integration.yaml`) | Mô hình 2: Native LAN 3 máy (`huong-dan-demo-3-may-chung-lan-chi-tiet.md`) |
| --- | --- | --- |
| Cách chạy `sshd` | `integration/target-entrypoint.py` tự sinh `/etc/ssh/sshd_config` và spawn `/usr/sbin/sshd -D -e` | Dịch vụ hệ thống `systemd` (`ssh` trên Ubuntu/Debian hoặc `sshd` trên Arch/EndeavourOS) |
| Tài khoản SSH | User chuyên biệt `lab` (không root, shell `/bin/sh`, mật khẩu rỗng nhưng tắt `PasswordAuthentication`) | User Linux thật `<USER_M1>` sở hữu thư mục repo trên Máy 1 |
| Cấp phát khóa | Tự động sinh Ed25519 vào Docker volume `/secrets` (`id_ed25519`, `known_hosts`), gắn read-only sang Attacker tại `/run/lab-secrets` | Chạy thủ công `ssh-keygen -t ed25519` + `ssh-copy-id <USER_M1>@<IP_M1>` |
| Xác minh Host Key | Có `/run/lab-secrets/known_hosts` → mặc định bật `RejectPolicy()` | Thường bỏ trống `LAB_KNOWN_HOSTS` để đổi IP Hotspot nhanh → dùng `AutoAddPolicy()` |
| Agent phòng thủ `:18080` | Không chạy `lan_defense.py` mặc định; L1/L2 cấu hình lúc khởi động container qua `shield-l1.yaml`, `shield-l2.yaml` | Chạy `sudo python3 integration/lan_defense.py` lắng nghe `:18080`, nhận lệnh từ God-View |
| Bề mặt đọc tệp của S1 | Giới hạn trong quyền đọc của user `lab` bên trong container (`/app/data/public`, `/home/lab`, các file world-readable) | Rộng hơn nhiều: mọi tệp user `<USER_M1>` có quyền đọc trên máy thật (cả `$HOME` và hệ thống) |

---

## 2. Nền tảng giao thức SSHv2 & SFTP ánh xạ vào mã nguồn S1

Để hiểu những gì thực sự chạy trên dây mạng (và xuất hiện trong Wireshark), cần đối chiếu kiến trúc 3 tầng của SSHv2 (RFC 4251–4254) với các lời gọi trong `attacker/scripts/ssh_chain.py` và `attacker/scripts/common.py`:

```mermaid
flowchart LR
    subgraph TCP["Tầng 4 — TCP (:22)"]
        T1["3-Way Handshake<br/>SYN → SYN,ACK → ACK"]
    end
    subgraph TRANS["SSH Transport Layer (RFC 4253)"]
        S1["Trao đổi Version Banner<br/>SSH-2.0-OpenSSH_..."]
        S2["Key Exchange (KEX)<br/>curve25519-sha256 / DH"]
        S3["Xác thực Host Key<br/>RejectPolicy / AutoAddPolicy"]
        S4["Thiết lập kênh mã hóa đối xứng<br/>(ChaCha20-Poly1305 / AES-GCM)"]
    end
    subgraph AUTH["SSH UserAuth Layer (RFC 4252)"]
        A1["publickey (Ed25519/RSA)<br/>hoặc password"]
    end
    subgraph CONN["SSH Connection Layer (RFC 4254)"]
        C1["Channel #1: exec<br/>python3 -u - (identity)"]
        C2["Channel #2: exec<br/>python3 -u - (resolve path)"]
        C3["Channel #3: subsystem sftp<br/>internal-sftp (read ≤ 16 KiB)"]
    end

    TCP --> S1 --> S2 --> S3 --> S4 --> AUTH --> C1 --> C2 --> C3
```

**Điểm kỹ thuật quan trọng khi phân tích gói tin (Wireshark):**
- Chỉ có **2 thứ đi ở dạng bản rõ (plaintext)** trên đường truyền: quá trình bắt tay TCP + chuỗi banner `SSH-2.0-...` (và các thông điệp đàm phán thuật toán KEX ban đầu).
- Ngay sau gói `New Keys`, **toàn bộ quá trình xác thực user, lệnh `python3 -u -`, tên file mục tiêu và nội dung file tải qua SFTP đều bị mã hóa hoàn toàn** (Wireshark chỉ thấy `SSHv2 Encrypted packet`).
- Điều này lý giải trực tiếp vì sao `integration/lan_packets.py` **không thể** (và chủ động không cố) kiểm tra nội dung gói tin SSH để biết hacker đọc file gì — nó chỉ lấy 48 byte header và gán nhãn `classification: "destination_port_only"`.

---

## 3. Giải phẫu chuyên sâu cơ chế Tấn công SSH Server (Kịch bản S1)

### 3.1. Luồng điều khiển End-to-End từ nút LAUNCH tới Target Server

```mermaid
sequenceDiagram
    participant UI as Attacker UI (:19090)
    participant API as Attacker Controller (Node.js)
    participant W as Worker ssh_chain.py (Python)
    participant SSHD as Target OpenSSH (:22)
    participant GV as God-View SIEM (:4000)

    UI->>API: POST /api/v1/runs {scenario:"S1", parameters:{hold_sec, target_file}}
    API->>API: validateStart() + tạo run_id + lưu .data/<id>.run.json (STARTING)
    API->>W: spawn(python, ["-u", "ssh_chain.py"], shell:false) + JSON qua stdin
    W-->>API: NDJSON {type:"ready", scenario:"S1"}
    API-->>GV: POST /api/events/attack (RUN_STATE: RUNNING)

    rect rgb(245, 240, 230)
        Note over W,SSHD: Giai đoạn 1 — Banner Grabbing (TCP Socket #1)
        W->>SSHD: TCP connect :22 (timeout 3s)
        SSHD-->>W: "SSH-2.0-OpenSSH_..." (≤ 256 bytes)
        W->>SSHD: Đóng socket #1
        W-->>API: progress 1_SSH_BANNER
    end

    rect rgb(235, 245, 255)
        Note over W,SSHD: Giai đoạn 2 — Xác thực & Định danh OS (TCP Socket #2 - Paramiko)
        W->>SSHD: Paramiko connect (KEX + HostKey + Pubkey/Password)
        W->>SSHD: exec_command("python3 -u -") -> lấy uid, gid, hostname
        SSHD-->>W: JSON identity
        W-->>API: progress 2_SSH_CONNECTED
    end

    rect rgb(255, 238, 238)
        Note over W,SSHD: Giai đoạn 3 — Dò đường dẫn & Đọc file SFTP
        W->>SSHD: exec_command("python3 -u -") -> RESOLVE_TARGET_FILE_PROGRAM
        SSHD-->>W: {found, remote_path, docs_dir, available_files}
        W->>SSHD: open_sftp() -> sftp.open(remote_path, "rb").read(16385)
        SSHD-->>W: Raw bytes (≤ 16 KiB)
        W->>W: Tính SHA-256 + UTF-8 decode
        W-->>API: progress 3_FILE_EXTRACTED
    end

    rect rgb(240, 248, 240)
        Note over W,SSHD: Giai đoạn 4 — Giữ phiên & Đóng sạch
        W-->>API: progress 4_SESSION_HOLD (hold_sec)
        W->>W: wait_stop(hold_sec) [đánh thức ngay khi SIGTERM]
        W->>SSHD: client.close() trong khối finally
        W-->>API: result {outcome:"OBSERVED", captured_file, stages}
    end

    API->>API: Chốt run COMPLETED + ghi .jsonl + đẩy outbox
    API-->>GV: POST /api/events/attack (WORKER_EVENT result + RUN_STATE COMPLETED)
    API-->>UI: Hiển thị Loot (SFTP EXTRACTED) + Log 4 giai đoạn
```

### 3.2. Kiểm tra đầu vào, quản lý tiến trình và cô lập lỗi ở Controller

- **Xác thực tham số (`attacker/src/attacks/catalog.ts`):**
  - `hold_sec`: số nguyên trong `[0, 30]`, mặc định `5`.
  - `target_file`: chuỗi không rỗng, độ dài tối đa `512` ký tự, từ chối mọi ký tự điều khiển (`[\x00-\x1f\x7f]`), mặc định `rd-confidential-hardware-blueprint.pdf`.
- **Thực thi không qua shell (`attacker/src/services/runs.ts`):**
  - Controller gọi `spawn(command, args, { detached: true, shell: false })` — loại bỏ hoàn toàn nguy cơ command injection ở máy Attacker.
  - Chỉ cho phép **1 run hoạt động tại một thời điểm** (nếu gọi song song sẽ trả HTTP `409 Conflict`).
  - Có **watchdog** mặc định `45,000 ms` (45 giây) và giới hạn tổng bộ đệm stdout `16 MiB` để tránh tiến trình treo vô hạn.
  - Khi dừng (`POST /api/v1/runs/:id/stop` hoặc `POST /api/runs/stop-all`), Controller gửi `SIGTERM` tới cả process group (`process.kill(-pid, 'SIGTERM')`) và chỉ dùng `SIGKILL` sau `graceMs = 5000 ms`.
- **Bền vững hóa bằng chứng (`attacker/src/services/telemetry.ts`):**
  - Mọi sự kiện được ghi nối vào `.data/<run_id>.jsonl` và ghi atomic (`.tmp` → `renameSync`) vào `.data/outbox/<event_id>.json`.
  - Timer flush mỗi **2 giây** về `POST /api/events/attack` trên God-View (timeout `1.5s`, tối đa 500 sự kiện chờ). Nếu God-View tạm mất kết nối, outbox tự retry mà không làm sập worker S1.

### 3.3. Cơ chế phân giải khóa SSH và đánh đổi bảo mật Host Key (`config.ts` & `common.py`)

1. **Thứ tự tự động tìm Private Key (`resolveDefaultSshKey()` trong `attacker/src/config.ts`):**
   - Ưu tiên 1: Biến môi trường `LAB_SSH_KEY_FILE`.
   - Ưu tiên 2: `/run/lab-secrets/id_ed25519` (Docker volume chia sẻ với Target).
   - Ưu tiên 3: `~/.ssh/id_ed25519`, sau đó `~/.ssh/id_rsa` — có xử lý `SUDO_USER` để khi chạy Controller bằng `sudo node attacker/dist/index.js` (cần cho S2), S1 vẫn tìm đúng key trong `/home/<user>/.ssh/` thay vì `/root/.ssh/`.
2. **Chế độ xác thực (`connect()` trong `attacker/scripts/common.py`):**
   - Luôn tắt `allow_agent=False` và `look_for_keys=False` để đảm bảo tính xác định (không tự ý mượn key từ `ssh-agent` của máy chủ).
   - Nếu có `password_file` → đọc mật khẩu từ tệp, cắt `\r\n`, đăng nhập bằng password.
   - Ngược lại → dùng `key_filename = ssh["key_file"]`.
   - Ba ngưỡng timeout đều đặt chặt ở **3 giây**: `timeout=3`, `banner_timeout=3`, `auth_timeout=3`.
3. **Chính sách xác minh Host Key (`known_hosts`):**
   - **Có `LAB_KNOWN_HOSTS` (hoặc `/run/lab-secrets/known_hosts` tồn tại):** Gọi `client.load_host_keys(known_hosts)` + `paramiko.RejectPolicy()`. Đây là chế độ **an toàn chuẩn**, từ chối kết nối nếu host key của server thay đổi (chống SSH MitM).
   - **Bỏ trống `LAB_KNOWN_HOSTS` (mặc định LAN Hotspot từ commit `c26cc1c`):** Gọi `paramiko.AutoAddPolicy()` — chấp nhận mọi host key lạ.
   - **Đánh giá bảo mật:** Đây là sự đánh đổi có chủ đích để khi đổi IP điện thoại phát Hotspot, nhóm không phải chạy lại `ssh-keyscan`. Tuy nhiên về mặt học thuật, tắt kiểm tra host key làm mất khả năng phát hiện tấn công MitM lên chính kênh SSH.

### 3.4. Chi tiết 4 giai đoạn thực thi trong `attacker/scripts/ssh_chain.py`

#### Giai đoạn 1 — `1_SSH_BANNER` (Thăm dò dịch vụ)
- Mở kết nối TCP trực tiếp tới `(target.ip, ssh_port)` (không qua Paramiko), đọc tối đa `256` byte banner SSHv2 (ví dụ `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13...`), sau đó đóng socket.
- **Lưu ý quan trọng:** Giai đoạn này tạo ra **kết nối TCP thứ 1** tới cổng `22` trước khi Paramiko mở **kết nối TCP thứ 2**. Vì vậy trên Wireshark và Sniffer Máy 1, mỗi lần chạy S1 thành công sẽ có **2 chuỗi bắt tay TCP (`SYN → SYN,ACK → ACK`)** nối tiếp nhau tới cổng `22`!

#### Giai đoạn 2 — `2_SSH_CONNECTED` (Xác thực & Thực thi mã từ xa qua `exec`)
- Thiết lập phiên SSHv2 đầy đủ bằng `common.connect(config)`.
- Gọi `remote_json(client, ...)` chạy lệnh `python3 -u -` trên Target, bơm mã nguồn Python qua `stdin`, đóng chiều ghi (`channel.shutdown_write()`) và thu thập `{uid, gid, hostname}` cùng `transport.remote_version`.
- **Rào chắn an toàn của `remote_json()`:**
  - Chỉ chạy các đoạn mã Python cứng nằm trong repository — API của Attacker không có tham số chạy lệnh shell tùy ý.
  - Tổng kích thước `stdout + stderr` bị giới hạn cứng ở **`32,768` bytes** (vượt quá ném `RuntimeError`).
  - Timeout toàn thao tác `12` giây; cứ mỗi `0.03` giây kiểm tra `STOP_EVENT` để hủy ngay lập tức nếu nhận tín hiệu dừng.

#### Giai đoạn 3 — `3_FILE_EXTRACTED` (Phân giải đường dẫn & Đọc tệp SFTP)
- Worker chạy chương trình `RESOLVE_TARGET_FILE_PROGRAM` trên Target qua `remote_json()` để tìm thư mục tài liệu `docs_dir` (thử `TARGET_DOCS_DIR`, `/app/data/public`, `~/cybersec-visualize/target-app/server/data/public`, `~/Project Github/...` và các mẫu `glob` dưới `/home/*`, `/opt/*`, `/srv/*`), đồng thời liệt kê tối đa `30` tệp trong `docs_dir`.
- **Cơ chế phân giải `target_file` theo 3 tầng ưu tiên:**
  1. **Đường dẫn tuyệt đối (`/`) hoặc thư mục nhà (`~`):** Thực thi `os.path.realpath(os.path.expanduser(req))`. Nếu tồn tại và là tệp thường (`os.path.isfile`) → chấp nhận ngay!
  2. **Đường dẫn tương đối chứa `/`:** Ghép lần lượt với `docs_dir`, tối đa 4 cấp thư mục cha của `docs_dir`, `$HOME`, `/app`, `os.getcwd()`.
  3. **Tên tệp đơn thuần (không có `/`):** Tìm trong `docs_dir` (nếu đúng là tên mặc định mà bị thiếu thì lấy tệp đầu tiên trong `available`), sau đó tìm trong `$HOME`.
- **Điểm cần lưu ý về tác động bảo mật (Blast Radius):**
  - `RESOLVE_TARGET_FILE_PROGRAM` **không áp dụng chroot hay kiểm tra path confinement** ở phía worker. Do đó, bất kỳ tệp thường nào trên Target mà tài khoản SSH (`lab` hoặc `<USER_M1>`) có quyền đọc ở mức OS (ví dụ `/etc/hostname`, `/etc/passwd`, tệp `.env` nếu thuộc user đó) đều đọc được — được chứng minh trực tiếp bởi bài test `test_s1_accepts_arbitrary_custom_path` trong `attacker/tests/test_workers.py`.
  - Việc ngăn chặn rò rỉ tệp ngoài vùng cho phép hoàn toàn phụ thuộc vào **quyền phân quyền hệ điều hành (DAC/POSIX permissions) và cô lập SSH/SFTP (như `ChrootDirectory`)** ở phía Target Server.
- **Kênh trích xuất SFTP (`_read_remote_file_sftp`):**
  - Mở subsystem SFTP trên phiên SSH hiện tại (`client.open_sftp()`, timeout kênh `5s`).
  - Đọc `MAX_READ_BYTES + 1` = `16,385` bytes; nếu vượt `16,384` bytes thì cắt gọn về đúng `16 KiB` và đặt `truncated = true`.
  - Tính `sha256` bằng `hashlib.sha256(data).hexdigest()` để đối chiếu tính toàn vẹn.
  - **Không sửa đổi hay xóa tệp trên Target** (chỉ mở chế độ đọc nhị phân `"rb"`).

#### Giai đoạn 4 — `4_SESSION_HOLD` & Bảng phân loại kết quả khi bị chặn

Khi `hold_sec > 0`, worker giữ phiên SSH đang mở để God-View và Host Agent kịp ghi nhận tiến trình con của `sshd` trên cây tiến trình, sau đó đóng phiên trong `finally`. Tùy vào **tầng nào chặn S1**, kết quả trả về của Attacker khác nhau rất rõ ràng:

| Tình huống phía Target | Ngoại lệ Python trong worker | Exit code | `result.outcome` | Trạng thái Run trên Attacker UI | Diễn giải kỹ thuật |
| --- | --- | --- | --- | --- | --- |
| Kết nối & đọc file thành công | Không có | `0` | `OBSERVED` | `COMPLETED` | Đủ 4 stage, tab `Loot` hiển thị nội dung file & SHA-256 |
| Sai khóa / thu hồi `authorized_keys` / `AllowUsers` / `DenyUsers` | `paramiko.AuthenticationException` | `0` | **`BLOCKED`** | `COMPLETED` | Nhánh xử lý riêng trong `common.py`: trả `authentication: "REJECTED"`, `remaining_steps: "NOT_EXECUTED"`, không lộ chi tiết secret |
| Bị `iptables INPUT -j DROP` cổng 22 (IP Blocklist / Auto-Mitigation) | `TimeoutError` / `socket.timeout` (treo ở `1_SSH_BANNER` sau 3s) | `1` | **`INCONCLUSIVE`** | **`FAILED`** | Rơi vào nhánh `Exception` chung vì ở phía client, `DROP` không phân biệt được với mất mạng hay host sập |
| `sshd` tắt hoặc bị `iptables -j REJECT` | `ConnectionRefusedError` | `1` | **`INCONCLUSIVE`** | **`FAILED`** | Nhận TCP `RST` ngay lập tức ở `1_SSH_BANNER` |
| Thiếu file key / thiếu `known_hosts` / thiếu Paramiko | `PrerequisiteError` | `3` | `INCONCLUSIVE` | `FAILED` | Lỗi điều kiện tiên quyết phía Attacker, chưa chạm Target |
| Người dùng bấm `STOP` hoặc `RESET LAB` (`stop-all`) | `Cancelled` (`SIGTERM`) | `0` | `INCONCLUSIVE` | `STOPPED` | `wait_stop()` thoát tức thì, `finally` đóng `client.close()` |

> **Lưu ý cực quan trọng:** Khi bị `iptables DROP` chặn thành công, Attacker UI sẽ hiện trạng thái Run là **`FAILED` (`TimeoutError: lab operation failed`)** chứ không hiện `BLOCKED`. Điều này hoàn toàn đúng về mặt thiết kế bảo mật (nguyên tắc *"never infer firewall block from a timeout alone"* trong [target-contract.md](../api/attacker/target-contract.md)); bằng chứng chặn phải đối chiếu từ bộ đếm gói của `iptables` và God-View/Wireshark.

---

## 4. Cơ chế Giám sát, Phát hiện & Tương quan Đa tầng (God-View SIEM)

God-View (`god-view/backend/src/`) tổng hợp tín hiệu về S1 SSH từ **3 luồng dữ liệu độc lập**:

```mermaid
flowchart TB
    subgraph M1["Máy 1 — Target Server"]
        SSHD["OpenSSH Daemon (:22)<br/>sshd → sshd-session → sftp-server"]
        SNIFF["lan_packets.py (pcapy)<br/>SNAPLEN=48 · BPF dst port 22"]
        HAGENT["lan_agent.py / host_agent.py<br/>Đọc /proc/[pid] & /proc/net/tcp"]
    end

    subgraph M2["Máy 2 — Attacker"]
        ATK["Runs + Telemetry Outbox<br/>ssh_chain.py NDJSON"]
    end

    subgraph M3["Máy 3 — God-View SIEM (:4000)"]
        EP1["POST /api/telemetry/packets"]
        EP2["POST /api/telemetry/host"]
        EP3["POST /api/events/attack"]
        ENG["DetectionRulesEngine<br/>Luật L1-SSH-001 (L2_OS · HIGH)"]
        CORR["MultiLayerCorrelationEngine<br/>Sliding Window 25s · ≥ 2 tầng"]
        AUTOMIT["TargetDefense Auto-Mitigation<br/>Auto-Shield L2 + Auto-Block IP (BOTH)"]
        UI["Socket.IO → Dashboard 3D/2D<br/>Packet Flow · Process Tree · Blocklist"]
    end

    SSHD -.-> SNIFF
    SSHD -.-> HAGENT
    SNIFF -->|"metadata header"| EP1
    HAGENT -->|"pstree + tcp counts"| EP2
    ATK -->|"RUN_STATE / WORKER_EVENT"| EP3

    EP1 --> ENG
    EP2 --> ENG
    EP3 --> ENG
    ENG -->|"RuleSignalEvent"| CORR
    ENG --> AUTOMIT
    CORR -->|"CORR-MULTI-L1"| AUTOMIT
    ENG --> UI
    CORR --> UI
    AUTOMIT --> UI
```

### 4.1. Đường 1 — Live Packet Sniffer (`integration/lan_packets.py`)

- **Giới hạn quyền riêng tư (`SNAPLEN = 48`):** Chỉ chụp tối đa 48 byte đầu của frame (Ethernet 14B + IPv4 header 20B không option + 14 byte đầu TCP header tới byte TCP Flags ở offset 47). **Không bao giờ đọc hay gửi payload ứng dụng**.
- **Biểu thức BPF (`capture_filter()`):**
  ```text
  ip and src host <attacker_ip> and dst host <target_ip>
    and (tcp dst port 22 or tcp dst port <http_port>)
    and (ip[0] & 15 = 5) and (ip[6:2] & 0x3fff = 0)
    and (tcp[13] & 7 != 0 or ip[2:2] > 20 + ((tcp[12] & 240) >> 2))
  ```
  - Chỉ giữ gói IPv4 chuẩn (IHL=5, không phân mảnh) từ Attacker → Target trên cổng `22` hoặc `http_port` mà có cờ `FIN`/`SYN`/`RST` (`tcp[13] & 7 != 0`) **hoặc** có payload TCP (`ip_total_len > 20 + tcp_hdr_len`), bỏ qua gói `ACK` rỗng.
- **Cách phân loại giao thức (`event()`):**
  - Nếu có cờ `SYN`, `RST`, hoặc `FIN` → gán `protocol = "TCP"`, `osi_layer = 4`.
  - Nếu là gói dữ liệu (`ACK`/`PSH,ACK` có `tcp.len > 0`) tới cổng `22` → gán `protocol = "SSH"`, `osi_layer = 4`, kèm `metadata: {"classification": "destination_port_only"}`.
- **Đánh giá luật trên God-View (`DetectionRulesEngine.ingestCapturedPacket()`):**
  - Điều kiện khớp luật **`L1-SSH-001`**:
    ```ts
    if (!matchedRule && (protocol === 'SSH' || packet.dst_port === 22)) {
      if ((knownNodes?.attacker && packet.src_ip === knownNodes.attacker) || packet.verdict !== 'OBSERVED') {
        matchedRule = this.rules.get('L1-SSH-001');
      }
    }
    ```
  - **Hệ quả quan trọng:**
    1. Vì kiểm tra `packet.dst_port === 22` và `cooldownMs: 0`, **ngay gói TCP `SYN` đầu tiên** của giai đoạn `1_SSH_BANNER` đã kích hoạt `L1-SSH-001` (dù chưa biết đăng nhập SSH có thành công hay không!).
    2. Do `libpcap` (`AF_PACKET` trên Linux) hook ở tầng link **trước khi Netfilter `INPUT` drop gói**, nên ngay cả khi `iptables` đã chặn IP Attacker bằng rule `pbl4-tv2-ban`, sniffer trên Máy 1 **vẫn nhìn thấy gói `SYN` đi vào card mạng**. Ở phía God-View (`server.ts` dòng 1423), backend kiểm tra `defense.isIpBlocked(item.src_ip)` để chuyển verdict gói đó từ `OBSERVED` sang `DROPPED` (`blocked_by_layer: 'L1_NETWORK'`).

### 4.2. Đường 2 — Host Telemetry Agent (`integration/host_agent.py` & `integration/lan_agent.py`)

- Đọc `/proc/[0-9]*/status` để dựng cây tiến trình (`pstree`) và `/proc/net/tcp` + `/proc/net/tcp6` để đếm kết nối `ESTABLISHED`, `SYN_RECV`, `TIME_WAIT`.
- Trong chế độ native LAN (`application_dir` khác `None`), hàm `_is_ssh_service_process()` chủ động đưa vào `pstree` các tiến trình có tên:
  - `sshd` (daemon chính lắng nghe cổng 22),
  - tiền tố `sshd-` (ví dụ `sshd-session` trên OpenSSH 9.8+ của Arch Linux),
  - `sftp-server` (tiến trình con phục vụ SFTP nếu cấu hình dùng binary ngoài).
- **Kỹ thuật tránh lỗi quyền (`count_fds = False`):** Vì `lan_agent.py` thường chạy bằng user thường không phải `root`, đọc `/proc/<pid_sshd>/fd` sẽ ném `PermissionError`. Code chủ động bỏ qua đếm FD cho các tiến trình SSH để giữ nguyên cây `sshd → sshd-session → sftp-server` trong `pstree` mà không làm sai lệch chỉ số FD của ứng dụng Node.js (được kiểm chứng bởi `test_native_metrics_include_sshd_and_sessions_without_root_fd_access`).
- **Điểm cần lưu ý:** `host_agent.py` chỉ xuất `pstree` (tên tiến trình + PID + UID, **không** xuất `cmdline` để tránh lộ tham số riêng tư) và **không** tự phát trường `reverse_shell`. Nhánh hiển thị `SSH SESSION ACTIVE` trên giao diện God-View (`god-view/frontend/app.js` hàm `buildTreeHtml()`) tự nhận diện bằng cách kiểm tra xem dưới nút `sshd`/`sshd-*` có tiến trình con nào đang chạy hay không (`hasSshChildSession`).

### 4.3. Đường 3 — Attacker Event Stream (`POST /api/events/attack`)

- Mọi sự kiện `RUN_STATE` và `WORKER_EVENT` của S1 được `DetectionRulesEngine.evaluateAttackEvent()` ánh xạ sang luật **`L1-SSH-001`** (cooldown `1,200 ms` theo `atk:<run_id>:L1-SSH-001`) và đồng thời sinh ra 1 gói tổng hợp (`capture_node: 'attacker-event-stream'`, `osi_layer: 7`, `protocol: 'SSH'`, `dst_port: 22`) qua `recordAttackEventPacket()`.
- `server.ts` gọi `activateSshSessionInTree()` khi thấy `RUNNING`/`progress` (trừ khi `defense.l2Os` đang bật hoặc `outcome === 'BLOCKED'`) và gọi `clearSshSessionInTree()` khi phiên kết thúc (`COMPLETED`/`STOPPED`/`FAILED`).
- **Mức độ bằng chứng:** Đường này mang tính chất *tự báo cáo từ Attacker* (phục vụ trực quan hóa & đối chiếu). Bằng chứng độc lập trên Target phải đến từ Đường 1 (`lan_packets.py`) và Đường 2 (`host_agent.py`).

### 4.4. Luật `L1-SSH-001` và Tương quan Đa tầng (`MultiLayerCorrelationEngine`)

| Thuộc tính luật `L1-SSH-001` | Giá trị trong `god-view/backend/src/detection-rules.ts` |
| --- | --- |
| `rule_id` | `L1-SSH-001` *(tên ID có tiền tố `L1-` theo quy ước cũ, nhưng thuộc tầng phòng thủ `L2_OS`)* |
| `defense_layer` / `osi_layer` | `L2_OS` / `'OS'` |
| `threshold_label` / `window_sec` | `SSH connection from attacker >= 1` / `10s` |
| `severity` / `default_action` | `HIGH` / `AUTO_BLOCK_IP` |

**Cơ chế tương quan đa tầng (`god-view/backend/src/correlation-engine.ts`):**
- Một mình `L1-SSH-001` lặp lại nhiều lần (chỉ 1 tầng `L2_OS`) **không** tự kích hoạt leo thang tương quan (`shouldTriggerEscalation = sortedLayers.length >= 2`, được test xác minh trong `correlation-engine.test.ts`).
- Nếu **cùng một `source_ip`** kích hoạt `L1-SSH-001` (`L2_OS`) **kết hợp** với `L1-ARP-001` (`L1_NETWORK`) hoặc `L7-DOS-001` (`L3_APP`) trong cửa sổ trượt **25 giây (`windowMs = 25_000`)**:
  - Tạo `CoordinatedIncident` với `risk_score` từ `72–90` (2 tầng) hoặc `92–100` (3 tầng).
  - Nếu `Auto-Mitigation` đang bật: tự động kích hoạt quy tắc leo thang **`CORR-MULTI-L1`** → đồng thời bật Khiên L1 (`setLayerAndSync('l1', true)`) và chặn IP nguồn ở chế độ `BOTH` (tức cài `iptables DROP` cổng `22,18000` trên Máy 1 + chặn L3 App).

---

## 5. Phân tích chuyên sâu cơ chế Phòng thủ SSH Server

### 5.1. Ma trận đối chiếu 5 cơ chế phòng thủ trong dự án đối với SSH (`:22`)

| Cơ chế phòng thủ | File thực thi chính | Có thực sự chặn kết nối SSH `:22` ở tầng OS/Kernel? | Chặn tại bước nào của S1? | Trạng thái trên God-View UI |
| --- | --- | --- | --- | --- |
| **1. Active IP Blocklist (Manual / Auto-Block / Correlation)** | `integration/lan_defense.py` (`rules["ban"]`) + `god-view/backend/src/defense.ts` (`blockIp`) | **CÓ — CHẶN THẬT 100%** bằng `iptables INPUT -j DROP` cho `--dports 22,18000` | Ngay TCP `SYN` của `1_SSH_BANNER` (hoặc cắt giữa phiên nếu auto-block kịp sau SYN đầu) | Active IP Blocklist hiện IP bị chặn (`L1_IPTABLES` hoặc `BOTH`), gói đánh dấu `DROPPED` |
| **2. Cứng hóa OpenSSH (`sshd_config` & thu hồi `authorized_keys`)** | `integration/target-entrypoint.py`, `/etc/ssh/sshd_config`, `~/.ssh/authorized_keys` | **CÓ — CHẶN THẬT 100%** ở tầng dịch vụ OpenSSH | Pha SSH UserAuth của `2_SSH_CONNECTED` (`1_SSH_BANNER` vẫn qua) | Worker trả `outcome: "BLOCKED"`, God-View đánh dấu `SHIELD_BLOCKED` / `DROPPED` |
| **3. Khiên L2 (`L2 · OS SHIELD`)** | `integration/lan_defense.py` → `integration/lan_limits.py` (LAN) · `shield-l2.yaml` + `l2-enable.sh` (Docker) | **KHÔNG CHẶN SSH `:22`** *(chỉ áp `RLIMIT_NOFILE ≤ 1024` cho Node.js, check `tcp_syncookies=1`, và trên Docker chạy Node bằng `www-data nologin`)* | **Không chặn bước nào** — S1 vẫn đăng nhập & trích xuất file SFTP thành công | **Mâu thuẫn:** UI vẫn gắn nhãn `DROPPED` / `SHIELD_BLOCKED` và xóa phiên SSH khỏi cây hiển thị! |
| **4. Khiên L1 (`L1 · NETWORK SHIELD`)** | `integration/lan_defense.py` (`network_shield`) · `l1-enable.sh` | **KHÔNG CHẶN SSH `:22`** *(chỉ ghim Static ARP cho Máy 3 và lọc SYN cho cổng `18000`/`8000`)* | Không tác động lên cổng 22 | Không đánh dấu chặn S1 |
| **5. Khiên L3 (`L3 · APPLICATION SHIELD`)** | `target-app/server/src/modules/defense/` | **KHÔNG CHẶN SSH `:22`** *(chỉ là NestJS Guard/Middleware cho HTTP `:18000`)* | Không tác động lên cổng 22 | Không đánh dấu chặn S1 |

---

### 5.2. Cơ chế 1 — Chặn trực tiếp bằng `iptables` qua Active IP Blocklist (Thực thi thật)

Đây là **hàng rào chặn SSH chủ động chính** trong mô hình demo 3 máy LAN.

#### Luật Netfilter thực sự được cài trên Máy 1 (`integration/lan_defense.py`)
```bash
iptables -I INPUT -i <iface> -s <attacker_ip> -d <target_ip> -p tcp \
  -m multiport --dports 22,18000 \
  -m comment --comment pbl4-tv2-ban -j DROP
```

- Dùng `-I INPUT` (chèn lên **đầu** chain `INPUT`) để ưu tiên cao hơn các rule `ALLOW` sẵn có của UFW/firewalld hoặc `ESTABLISHED,RELATED` phía dưới! Nhờ vậy, kể cả một phiên SSH **đã thiết lập `ESTABLISHED` trước đó**, ngay khi rule được chèn lên đầu chain `INPUT`, mọi gói tin tiếp theo từ Attacker tới cổng `22` đều bị drop tức thì.
- Dùng `iptables -C INPUT ...` trước và sau khi `-I`/`-D` để đảm bảo **idempotent** (không cài trùng lặp, tự xóa tối đa 5 rule trùng nếu bị cài ngoài) và **xác minh trạng thái thật của kernel** (tương thích cả `iptables-legacy` lẫn `iptables-nft` như Arch Linux).

#### Ba con đường kích hoạt rule `pbl4-tv2-ban`
1. **Thủ công (Admin Block):** Quản trị viên trên God-View bấm `BLOCK <IP_M2>` (`POST /api/defense/blocklist/block`, chọn `enforcement: 'L1_IPTABLES'` hoặc `'BOTH'`) → `TargetDefense.blockIp()` gửi `POST http://<IP_M1>:18080/api/blocklist/block` (timeout `1.5s`).
2. **Tự động tức thì (Auto-Mitigation):** Khi bật `AUTO-MITIGATION = ON` và `auto_block_ip = true`:
   - Ngay khi gói `SYN` đầu tiên của S1 (từ `lan_packets.py`) hoặc `RUN_STATE: RUNNING` (từ Attacker) tạo ra hit `L1-SSH-001`, `handleRuleHitAutoMitigation()` tự động gọi `blockIp({ ip: hit.src_ip, source: 'AUTO_RULE', enforcement: 'BOTH', rule_id: 'L1-SSH-001' })`.
   - Có cơ chế chống trùng lặp `inFlightBlocks` và ghi đo độ trễ phản ứng thực tế (`last_reaction_ms`, `avg_reaction_ms`).
   - **Tác động race-condition thú vị khi chạy thực tế:** Vì `ssh_chain.py` mở **2 kết nối TCP** (`1_SSH_BANNER` rồi mới `2_SSH_CONNECTED`) và có thêm bước `exec` + `sftp`, nếu `lan_packets.py` báo gói `SYN` của `1_SSH_BANNER` về God-View trong vòng vài chục mili-giây và God-View kịp đẩy lệnh `iptables` xuống Máy 1 (`:18080`), thì **kết nối Paramiko thứ 2 (hoặc pha SFTP) sẽ bị cắt giữa chừng trước khi đánh cắp được file!**
3. **Leo thang tương quan đa tầng (`CORR-MULTI-L1`):** Khi Attacker chạy S1 cùng với S2 hoặc S3 trong vòng 25 giây và Auto-Mitigation đang bật.

#### Các cơ chế tự vệ (Safety Rails) của Defense Agent (`lan_defense.py` & `lan_scope.py`)
- **Chống tự khóa Monitor (Anti-Lockout):** `Agent.verify_request()` chỉ nhận kết nối từ đúng IP Monitor; `Handler` từ chối request có header `Origin` (chống CSRF từ trình duyệt); `Firewall.dispatch()` chỉ cho phép chặn duy nhất `scope.peer` (IP Attacker), trả `403` với mọi IP khác; `scope.check_monitor()` đối chiếu lại `whitelist_ips` của God-View trước mỗi thao tác chặn.
- **Tự dọn dẹp an toàn:** `POST /api/reset` (1-Touch Reset) hoặc nhấn `Ctrl+C` (`SIGINT`/`SIGTERM`) đều chạy `Firewall.reset()` gỡ sạch `pbl4-tv2-ban`, `pbl4-tv2-syn`, Static ARP do agent sở hữu và trả lại `RLIMIT_NOFILE` ban đầu trong `< 3` giây.

---

### 5.3. Cơ chế 2 — Cứng hóa tầng dịch vụ OpenSSH (`sshd_config`)

Trong Docker Lab (`integration/target-entrypoint.py`), cấu hình `sshd_config` được sinh cứng với các chính sách bảo mật nền tảng:

```text
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
AllowUsers lab
UsePAM no
PidFile /run/sshd.pid
Subsystem sftp internal-sftp
```

| Chỉ thị `sshd_config` | Tác dụng phòng thủ | Khoảng trống còn lại trong lab |
| --- | --- | --- |
| `PasswordAuthentication no` + `KbdInteractiveAuthentication no` | Loại bỏ hoàn toàn tấn công dò mật khẩu (brute-force / dictionary attack) | Không ngăn được khi kẻ tấn công đã có private key hợp lệ |
| `PubkeyAuthentication yes` + `HostKey ...ed25519` | Dùng mật mã đường cong elliptic Ed25519 tốc độ cao, chống yếu điểm RSA khóa ngắn | Chưa có `MaxAuthTries`, `LoginGraceTime` tùy biến |
| `PermitRootLogin no` + `AllowUsers lab` | Giới hạn đúng 1 tài khoản không đặc quyền | User `lab` vẫn có shell `/bin/sh` và không bị `ChrootDirectory` nên đọc được các file world-readable |
| `Subsystem sftp internal-sftp` | Không phải gọi tiến trình `/usr/lib/openssh/sftp-server` bên ngoài, sẵn sàng cho chroot | Hiện chưa gắn `ForceCommand internal-sftp` hay `ChrootDirectory` (vì S1 cần `exec_command("python3 -u -")`) |
| **Native LAN 3 máy** | Phụ thuộc hoàn toàn vào cấu hình `/etc/ssh/sshd_config` mặc định của distro trên Máy 1 | Nhiều distro mặc định vẫn bật `PasswordAuthentication yes`, chưa giới hạn `AllowUsers`, và tài khoản `<USER_M1>` có quyền rất rộng trên máy thật |

---

### 5.4. Cơ chế 3 — Giải phẫu khoảng trống của Khiên L2 (`L2 · OS SHIELD`)

Đây là điểm cần phân tích minh bạch nhất để tránh hiểu sai khi demo hoặc khi bị giảng viên phản biện:

```mermaid
flowchart LR
    BTN["Bấm nút L2 · OS SHIELD<br/>trên God-View"] --> GV["God-View Backend<br/>defense.l2Os = true"]
    GV --> UI["UI & Detection Engine:<br/>• Gắn nhãn S1 = DROPPED/SHIELD_BLOCKED<br/>• Xóa SSH khỏi cây hiển thị<br/>• Vẽ vòng khiên L2 chặn tia S1"]
    GV -->|"POST :18080/api/defense/l2"| AGENT["lan_defense.py → lan_limits.py<br/>TargetLimits.apply(true)"]
    AGENT --> ACT["Thực thi thật trên Linux Máy 1:<br/>1. Kiểm tra tcp_syncookies == 1<br/>2. prlimit(pid_node, RLIMIT_NOFILE ≤ 1024)"]
    ACT -.->|"KHÔNG TÁC ĐỘNG"| SSHD["OpenSSH Daemon (:22)<br/>Vẫn mở & chấp nhận kết nối S1!"]
```

**Bằng chứng trực tiếp trong mã nguồn:**
1. **`integration/lan_defense.py` (dòng 146):** Khi nhận `POST /api/defense/l2`, `Firewall.dispatch()` gọi `self.limits.apply(enabled)`.
2. **`integration/lan_limits.py` (dòng 58–102):** `TargetLimits.apply()` chỉ tìm đúng 1 tiến trình `node dist/main.js` (ElectroShop), kiểm tra `/proc/sys/net/ipv4/tcp_syncookies == 1` và hạ `RLIMIT_NOFILE` mềm xuống `min(soft, 1024)`. File thậm chí có docstring ghi rõ: *"Reversible, Target-only L2 control. No changes to accounts or host sysctls."*
3. **`integration/target-entrypoint.py` (dòng 52–62) & `integration/shield-l2.yaml`:** Trong Docker, `LAB_L2_ENABLED=1` chạy tiến trình `node dist/main.js` dưới user `www-data` (`/usr/sbin/nologin`) với giới hạn `cpus: 1.0`, `mem_limit: 512m`, `pids_limit: 128`, `nofile: 1024`, nhưng vẫn spawn `/usr/sbin/sshd -D -e` cho user `lab` bình thường.
4. **`god-view/backend/src/server.ts` (dòng 1196, 1277, 1344) & `detection-rules.ts` (dòng 676, 837):** Khi `defense.l2Os === true`, God-View mặc định suy luận mọi gói/sự kiện S1 đã bị chặn (`verdict = 'DROPPED'`, `mitigation_applied = 'SHIELD_BLOCKED'`), đồng thời ẩn `reverse_shell` và `suspicious_processes` khỏi giao diện.

**Hệ quả thực tế & quy tắc vận hành đúng:**
- **Vì sao xảy ra khoảng trống này?** Trong giai đoạn đầu của dự án, Khiên L2 được thiết kế cho nhóm kịch bản OS cũ (SYN Flood → `tcp_syncookies=1`, FD Exhaustion S3 → `RLIMIT_NOFILE`, Web Command Injection Reverse Shell → `www-data nologin`, Fork Bomb → `cgroups`). Khi dự án tinh gọn còn 3 kịch bản (`S1 SSH`, `S2 ARP`, `S3 DDoS`) và gán S1 vào cột `L2_OS`, nhãn UI được cập nhật thành *"SSH Access Control"* nhưng backend `lan_limits.py` vẫn giữ nguyên hành vi cũ (chỉ giới hạn tiến trình Node.js).
- **Cách demo chính xác không gây mâu thuẫn bằng chứng:**
  - Đối với pha phòng thủ S1, **KHÔNG** chỉ bật mỗi nút `L2 · OS SHIELD` rồi kết luận SSH đã bị chặn.
  - Phải sử dụng **Active IP Blocklist (`BLOCK <IP_M2>` ở chế độ `L1_IPTABLES` hoặc `BOTH`)** hoặc bật **`AUTO-MITIGATION` (có `Auto-Block IP`)** — đúng như quy trình trong [huong-dan-demo-3-may-chung-lan-chi-tiet.md](../../local/huong-dan-demo-3-may-chung-lan-chi-tiet.md) (mục 6), hoặc trình diễn thêm **thu hồi `authorized_keys`** để chứng minh chặn ở tầng xác thực OpenSSH (`outcome: "BLOCKED"`).

---

## 6. Ma trận Bằng chứng (Evidence Matrix) & Kiểm chứng thực địa

Tương tự nguyên tắc kiểm chứng bằng chứng ở [giai-thich-arp-va-khien-network.md](giai-thich-arp-va-khien-network.md), không bao giờ chỉ dựa vào màu đỏ/xanh trên God-View để kết luận. Bảng dưới đây phân tách bằng chứng thực tế trên hệ điều hành với trạng thái hiển thị:

| Điều cần chứng minh | Bằng chứng thực tế đủ sức thuyết phục | Điều chưa đủ để kết luận |
| --- | --- | --- |
| Attacker đã kết nối và xác thực SSH thật | Nhật ký OpenSSH trên Máy 1 ghi `Accepted publickey for <user> from <IP_M2>` + Wireshark có `SYN → SYN,ACK → ACK` và luồng `SSHv2` | Chỉ có trạng thái `RUNNING` trên Attacker UI |
| S1 đã trích xuất đúng file thật từ Target | Nội dung file trong tab `Loot` và mã băm **SHA-256** khớp với `sha256sum <remote_path>` chạy trực tiếp trên Máy 1 | Chỉ có dòng `COMPLETED` |
| Phiên SSH đang mở trên OS của Target | Trong lúc `hold_sec`, chạy `ss -tnp \| grep :22` thấy `ESTAB` với `<IP_M2>` và `ps -ef \| grep sshd` thấy tiến trình con phiên SSH | Chỉ thấy node PID `412` giả lập trên God-View khi chưa chạy `lan_agent.py` |
| IP Blocklist (`iptables`) đã chặn SSH thật | Trên Máy 1: `sudo iptables -L INPUT -nv --line-numbers` thấy rule `pbl4-tv2-ban` với **bộ đếm `pkts` tăng lên** khi S1 chạy lại; Wireshark chỉ thấy `SYN` lặp lại (TCP Retransmission), **không có `SYN,ACK`**; Attacker báo `TimeoutError` và không có `Loot` | Chỉ thấy IP xuất hiện trong danh sách Blocklist trên God-View (nếu `l1_synced=false`) |
| OpenSSH từ chối xác thực (Policy Block) | Nhật ký `sshd` ghi `Failed publickey` / `User ... not allowed because not listed in AllowUsers`; Attacker trả `outcome: "BLOCKED"` và `remaining_steps: "NOT_EXECUTED"` | Chỉ thấy Khiên L2 sáng màu xanh trên God-View |

### Lệnh đối chiếu nhanh trên Máy 1 (chỉ đọc) và Wireshark

```bash
# 1. Xem nhật ký xác thực OpenSSH theo thời gian thực
sudo journalctl -u ssh -u sshd -f -n 30

# 2. Kiểm tra các phiên TCP cổng 22 đang mở & tiến trình sở hữu
sudo ss -tnp '( sport = :22 )'

# 3. Kiểm tra rule chặn iptables và bộ đếm gói tin bị DROP thực tế
sudo iptables -L INPUT -nv --line-numbers | grep -E "pkts|pbl4-tv2-ban"

# 4. Đối chiếu mã băm SHA-256 của file bị S1 trích xuất
sha256sum target-app/server/data/public/rd-confidential-hardware-blueprint.pdf
```

**Bộ lọc Wireshark trên Máy 1:**
- Xem toàn bộ phiên SSH giữa Máy 2 và Máy 1:
  ```text
  tcp.port == 22 && ip.addr == <IP_M2> && ip.addr == <IP_M1>
  ```
- Kiểm chứng pha bị `iptables DROP` (chỉ có `SYN` từ Máy 2 và các gói retransmission, không có phản hồi từ Máy 1):
  ```text
  tcp.dstport == 22 && ip.src == <IP_M2> && ip.dst == <IP_M1> && tcp.flags.syn == 1
  ```

---

## 7. Đề xuất Nâng cấp Phòng thủ SSH Chiều sâu (Hardening Roadmap)

Nếu nhóm muốn đóng hoàn toàn khoảng trống của Khiên L2 và nâng cấp phòng thủ SSH đạt chuẩn thực tế sản xuất (Production Defense-in-Depth), có thể triển khai theo 4 lớp bổ trợ sau:

### 7.1. Đóng khoảng trống Khiên L2 trên `lan_defense.py` (Chặn SSH thật ở tầng OS)

Thay vì chỉ hạ `RLIMIT_NOFILE` cho tiến trình Node.js khi `POST /api/defense/l2 {"enabled": true}`, có thể mở rộng `lan_defense.py` theo một trong hai cơ chế hoàn nguyên được (reversible):

- **Phương án A — Quản lý drop-in policy OpenSSH (`/etc/ssh/sshd_config.d/99-pbl4-l2.conf`):**
  - Khi bật L2: ghi tệp drop-in chứa `Match Address <attacker_ip>` → `DenyUsers *` (hoặc `AllowUsers` chỉ cho IP quản trị), kiểm tra cú pháp bằng `sshd -t`, sau đó `systemctl reload sshd` (an toàn, không làm rớt phiên SSH quản trị của admin hiện tại, và OpenSSH từ chối đúng ở pha xác thực → S1 trả chuẩn `outcome: "BLOCKED"`!).
  - Khi tắt L2 / Reset: xóa tệp `99-pbl4-l2.conf` → `sshd -t` → `systemctl reload sshd`.
  - *Ưu điểm:* Thực sự là **OS-level SSH Access Control**, tách biệt hoàn toàn với `iptables` (tầng L1), đồng bộ ngữ nghĩa giữa UI, `lan_defense.py` và kết quả `BLOCKED` của S1.
- **Phương án B — Giới hạn tần suất kết nối SSH tại tầng Kernel (`iptables` riêng cho L1/SSH):**
  - Bổ sung rule chống brute-force / port-hammering cổng 22 (ví dụ giới hạn `<= 3` kết nối `SYN` mới mỗi 30 giây theo `srcip` bằng `hashlimit` hoặc `recent`) song song với `Fail2ban` đọc `journalctl -u sshd`.

### 7.2. Thu hẹp vùng tác động (Blast Radius) của tài khoản SSH & SFTP

1. **Tách riêng tài khoản SSH trên Native LAN:** Không dùng user cá nhân `<USER_M1>` (vốn có quyền đọc toàn bộ `$HOME` và có thể có `sudo`). Tạo user chuyên biệt `pbl4-lab` không thuộc nhóm `sudo`/`wheel`.
2. **Cô lập SFTP bằng `ChrootDirectory` + `ForceCommand internal-sftp`:**
   - Nếu mục tiêu thực tế chỉ là cho phép tải tài liệu mà không cho chạy shell/Python từ xa (`exec`), cấu hình:
     ```text
     Match User pbl4-lab
         ChrootDirectory /srv/pbl4-jail
         ForceCommand internal-sftp
         AllowTcpForwarding no
         X11Forwarding no
     ```
   - Khi đó: bước `2_SSH_CONNECTED` (`exec_command("python3 -u -")`) sẽ bị chặn hoàn toàn và SFTP chỉ nhìn thấy đúng thư mục `/srv/pbl4-jail` — chặn triệt để rủi ro đọc `/etc/hostname` hay tệp ngoài thư mục public.
3. **Cứng hóa `sshd_config` trên Máy 1 LAN:** Bắt buộc `PasswordAuthentication no`, `PermitRootLogin no`, `MaxAuthTries 3`, `LoginGraceTime 20`, `ClientAliveInterval 300`, `AllowTcpForwarding no`.
4. **Khôi phục Host Key Pinning (`RejectPolicy`) cho môi trường nhạy cảm:** Khi cố định mạng lab, luôn cấu hình `LAB_KNOWN_HOSTS` (từ public key `/etc/ssh/ssh_host_ed25519_key.pub` lấy qua kênh tin cậy) để không phụ thuộc `AutoAddPolicy()`.

---

## 8. Bộ Câu Hỏi Phản Biện Thường Gặp (Q&A Bảo vệ Đồ án)

**1. S1 có phải tấn công Brute-force mật khẩu SSH không?**  
Không. S1 mô phỏng kịch bản **Post-Authentication Access & Data Exfiltration**: giả định kẻ tấn công đã có thông tin đăng nhập hợp lệ (khóa Ed25519 hoặc tệp secret cấu hình sẵn), từ đó thực hiện thăm dò banner, đăng nhập SSH, chạy lệnh lấy danh tính OS (`uid`/`gid`/`hostname`) và đánh cắp tệp qua kênh mã hóa SFTP. Thiết kế này tuân thủ ràng buộc an toàn phòng lab trong `target-contract.md` (không dò danh sách mật khẩu).

**2. Tại sao trên Wireshark không thấy nội dung file bị S1 đánh cắp, trong khi S2 ARP Spoofing lại đọc thấy HTTP rõ ràng?**  
Vì ElectroShop chạy trên **HTTP không mã hóa** (plaintext), nên khi S2 bẻ lái lưu lượng qua Attacker, payload hiện nguyên văn. Ngược lại, S1 chạy trên **SSHv2 + SFTP**: ngay sau bước bắt tay TCP, trao đổi banner và Key Exchange (Curve25519/DH), toàn bộ kênh truyền (gồm lệnh `python3`, tên file và dữ liệu file) đều được mã hóa đối xứng đầu-cuối. Vì vậy Wireshark và `lan_packets.py` chỉ thấy `SSHv2 Encrypted packet`.

**3. Tại sao `lan_packets.py` chỉ chụp 48 byte (`SNAPLEN = 48`) mà vẫn phát hiện được S1?**  
48 byte vừa đủ chứa Ethernet header (14B) + IPv4 header (20B) + 14 byte đầu của TCP header (gồm `src_port`, `dst_port`, `seq`, `ack`, `data_offset`, `flags`). `lan_packets.py` không đọc payload để bảo vệ quyền riêng tư và giảm tải CPU; nó nhận diện lưu lượng SSH dựa trên **cổng đích TCP 22** (`classification: "destination_port_only"`) kết hợp IP nguồn là Attacker, rồi gửi về God-View khớp luật `L1-SSH-001`.

**4. Tại sao khi bật `BLOCK IP` (iptables DROP) chặn được S1 thì Attacker UI lại hiện `FAILED` (`INCONCLUSIVE`) thay vì `BLOCKED`?**  
Vì luật `pbl4-tv2-ban` dùng target `-j DROP` — kernel bỏ gói tin âm thầm không trả lời gì cả. Ở phía client (`ssh_chain.py`), TCP `connect()` chỉ biết bị hết thời gian chờ (`TimeoutError` sau 3 giây), không có cơ sở mật mã để khẳng định đó là tường lửa chặn hay rớt mạng Wi-Fi, nên `common.py` phân loại trung thực là `INCONCLUSIVE` (`FAILED`). Nhãn `BLOCKED` chỉ được worker trả về khi chính OpenSSH từ chối xác thực (`paramiko.AuthenticationException`, ví dụ khi thu hồi `authorized_keys` hoặc cấm bằng `AllowUsers`/`DenyUsers`).

**5. Nếu đang bật `BLOCK IP` rồi, tại sao Sniffer trên Máy 1 và Wireshark vẫn thấy gói TCP `SYN` từ Máy 2 bay vào cổng 22?**  
Do vị trí hook trong nhân Linux: `libpcap` (`AF_PACKET`) đọc bản sao gói tin ngay khi driver card mạng nhận frame, **trước** khi gói đi vào Netfilter chain `INPUT` để `iptables` quyết định `DROP`. Bằng chứng gói đã bị chặn nằm ở việc: (a) bộ đếm `pkts` của rule `pbl4-tv2-ban` tăng lên, và (b) trên Wireshark **không hề có gói `SYN,ACK`** trả ngược về Máy 2.

**6. Tại sao trong code hiện tại, bật riêng nút Khiên L2 (`L2 · OS SHIELD`) không ngăn được S1 đọc file qua SFTP?**  
Vì trong codebase hiện tại, `POST /api/defense/l2` trên `lan_defense.py` gọi `TargetLimits.apply()` (`lan_limits.py`) vốn chỉ kiểm tra `tcp_syncookies=1` và hạ `RLIMIT_NOFILE` xuống `1024` cho tiến trình Web Node.js (`dist/main.js`), không can thiệp vào `sshd` hay cổng `22`. Trong khi đó God-View suy luận `defense.l2Os === true` để hiển thị chặn S1 trên UI. Vì vậy khi demo chặn S1 thật, bắt buộc phải dùng **Active IP Blocklist (`iptables DROP` cổng 22)** (thủ công hoặc qua **Auto-Mitigation**) hoặc thu hồi quyền đăng nhập trong `sshd`.

**7. Tại sao Khiên L3 (Rate Limit của ElectroShop) không chặn được S1?**  
Khiên L3 được cài đặt bằng NestJS Guard/Middleware nằm trong tiến trình Node.js lắng nghe cổng HTTP `18000`. Còn SSH chạy trên một daemon hoàn toàn khác (`sshd`) lắng nghe cổng TCP `22`. Hai dịch vụ độc lập nhau ở tầng ứng dụng/vận chuyển, nên bảo vệ Web App không tự động bảo vệ SSH Server — đây chính là lý do phải áp dụng **Phòng thủ chiều sâu (Defense-in-Depth)** ở nhiều tầng.

---

## 9. Bản đồ mã nguồn (Code Map) & Mức độ kiểm chứng

### 9.1. Bản đồ tệp mã nguồn liên quan trực tiếp tới SSH

| Nhóm | Tệp mã nguồn | Hàm / Thành phần trọng tâm cần đọc |
| --- | --- | --- |
| **Attacker Worker** | [attacker/scripts/ssh_chain.py](../../attacker/scripts/ssh_chain.py) | `RESOLVE_TARGET_FILE_PROGRAM`, `_read_remote_file_sftp()`, `execute()` (4 stages) |
| **Attacker Protocol** | [attacker/scripts/common.py](../../attacker/scripts/common.py) | `connect()`, `remote_json()`, `wait_stop()`, `main()` (`AuthenticationException` → `BLOCKED`) |
| **Attacker Controller** | [attacker/src/config.ts](../../attacker/src/config.ts) | `resolveDefaultSshKey()`, cấu hình `ssh` (`known_hosts`, `key_file`, `password_file`, `target_docs_dir`) |
| **Attacker Catalog & Runs** | [attacker/src/attacks/catalog.ts](../../attacker/src/attacks/catalog.ts), [attacker/src/services/runs.ts](../../attacker/src/services/runs.ts) | Định nghĩa `S1`, `validateScenarioParameters()`, `spawnHostRun()`, `stop()`, `stopAll()` |
| **Attacker UI & Loot** | [attacker/public/app.js](../../attacker/public/app.js) | `formatEventSummary()`, `renderLoot()` (`SFTP EXTRACTED`, SHA-256, file chips) |
| **Target SSH (Docker)** | [integration/target-entrypoint.py](../../integration/target-entrypoint.py), [integration/target.Dockerfile](../../integration/target.Dockerfile) | Sinh Ed25519 key, `known_hosts`, `/etc/ssh/sshd_config`, khởi chạy `sshd -D -e` & `www-data` |
| **Target Sniffer** | [integration/lan_packets.py](../../integration/lan_packets.py) | `SNAPLEN = 48`, `capture_filter()` (`tcp dst port 22`), `event()` (`destination_port_only`) |
| **Target Host Agent** | [integration/host_agent.py](../../integration/host_agent.py), [integration/lan_agent.py](../../integration/lan_agent.py) | `_is_ssh_service_process()`, `process_metrics()` (`count_fds = False` cho `sshd`), `tcp_counts()` |
| **Target Defense Agent** | [integration/lan_defense.py](../../integration/lan_defense.py), [integration/lan_limits.py](../../integration/lan_limits.py) | `Firewall.rules["ban"]` (`--dports 22,18000`), `Firewall.dispatch()`, `TargetLimits.apply()` |
| **God-View Detection** | [god-view/backend/src/detection-rules.ts](../../god-view/backend/src/detection-rules.ts) | `L1-SSH-001`, `ingestCapturedPacket()`, `evaluateHostTelemetry()`, `evaluateAttackEvent()`, `recordAttackEventPacket()` |
| **God-View Correlation** | [god-view/backend/src/correlation-engine.ts](../../god-view/backend/src/correlation-engine.ts) | `CORRELATION_RULE_LAYER_MAP` (`L1-SSH-001 -> L2_OS`), cửa sổ `25s`, `CORR-MULTI-L1` |
| **God-View Orchestrator** | [god-view/backend/src/defense.ts](../../god-view/backend/src/defense.ts), [god-view/backend/src/server.ts](../../god-view/backend/src/server.ts) | `blockIp()`, `handleRuleHitAutoMitigation()`, `setLayerAndSync()`, `activateSshSessionInTree()` |
| **God-View Frontend** | [god-view/frontend/app.js](../../god-view/frontend/app.js) | `buildTreeHtml()` (`hasSshChildSession`), `L2_OS` shield rendering, `SSH_CHAIN` particle handling |

### 9.2. Mức độ kiểm chứng

Các kiểm thử tự động offline sau đã được chạy trực tiếp trên working tree hiện tại (commit `805ea45`) để xác minh hành vi đọc từ mã nguồn:

| Bộ kiểm thử | Lệnh chạy | Kết quả | Nội dung xác minh liên quan SSH |
| --- | --- | --- | --- |
| Attacker Python Workers | `python3 -m unittest attacker/tests/test_workers.py -v` | **9/9 PASS** | Kết nối S1 + đọc SFTP + SHA-256, chấp nhận đường dẫn tùy ý (`/etc/hostname`), từ chối path lỗi, hủy `hold_sec` tức thì, `AutoAddPolicy` khi bỏ trống `known_hosts`, không giả lập thành công khi thiếu cấu hình |
| Target Host Agent | `PYTHONPATH=integration python3 -m unittest integration/test_host_agent.py -v` | **10/10 PASS** | Xuất cây `sshd -> sshd-session -> sftp-server` không cần quyền đọc `/fd` của root, không rò rỉ `cmdline` |
| Target LAN Services | `PYTHONPATH=integration python3 -m unittest integration/test_lan_services.py -v` | **24/24 PASS** | Phân loại gói `TCP`/`SSH` cổng 22 với `SNAPLEN=48` không lộ payload, quản lý rule `iptables` idempotent (`pbl4-tv2-ban`), bảo vệ whitelist, hành vi `TargetLimits` (`RLIMIT_NOFILE`) |
| God-View Backend | `npm --prefix god-view/backend test` | **8/8 PASS** | Kích hoạt `L1-SSH-001` và `reverse_shell.active` từ S1, không leo thang khi chỉ có 1 lớp SSH, leo thang đa tầng khi kết hợp S1 + S3 trong 25s, Auto-Mitigation & 1-Touch Reset |

> **Giới hạn kiểm chứng:** Các kết quả trên là kiểm thử đơn vị và tích hợp cục bộ (dùng mock socket/iptables/target server). Tài liệu này không thực hiện chạy lại SSH hoặc chỉnh sửa `iptables` trực tiếp trên 3 máy thật trong LAN tại thời điểm biên soạn.
