"""F2-T2: metadata phòng thủ cho lưu lượng Máy 2 đến dịch vụ Máy 1."""
from datetime import datetime, timezone
import http.client
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

from lan_agent import MONITOR_ERRORS
from lan_scope import arguments, from_args, private_ip

# Ethernet + IPv4 + TCP through flags only. Never request the application bytes.
SNAPLEN = 48


def capture_filter(scope, http_port=18000, arp_client_ip=None):
    arp_client_ip = private_ip(arp_client_ip or scope.monitor)
    return (
        f"(arp and (((arp src host {scope.peer} or arp src host {arp_client_ip}) "
        f"and arp dst host {scope.target}) or "
        f"(arp src host {scope.target} and arp dst host {arp_client_ip} and arp[6:2] == 1))) or "
        f"(ip and src host {scope.peer} and dst host {scope.target} and "
        f"(tcp dst port 22 or tcp dst port {int(http_port)}) and (ip[0] & 15 = 5) and "
        "(ip[6:2] & 0x3fff = 0) and (tcp[13] & 7 != 0 or ip[2:2] > 20 + ((tcp[12] & 240) >> 2)))"
    )


def event(scope, iface, header, frame, http_port=18000, arp_client_ip=None):
    http_port = int(http_port)
    if len(frame) < 42:
        return None
    fields = {}
    source_ip = scope.peer
    dest_ip = scope.target
    expected_client = arp_client_ip or scope.monitor
    if frame[12:14] == b'\x08\x06':
        source_ip = socket.inet_ntoa(frame[28:32])
        dest_ip = socket.inet_ntoa(frame[38:42])
        if frame[14:20] != b'\x00\x01\x08\x00\x06\x04' or frame[20:22] not in (b'\0\1', b'\0\2'):
            return None
        is_incoming_to_target = source_ip in (scope.peer, expected_client) and dest_ip == scope.target
        is_outgoing_request = frame[21] == 1 and source_ip == scope.target and dest_ip == expected_client
        if not (is_incoming_to_target or is_outgoing_request):
            return None
        protocol, layer = "ARP", 2
        eth_src = frame[6:12].hex(":")
        arp_hwsrc = frame[22:28].hex(":")
        fields.update(
            arp_opcode="REQUEST" if frame[21] == 1 else "REPLY",
            src_mac=arp_hwsrc,
            dst_mac=frame[:6].hex(":"),
            metadata={
                "eth_src": eth_src,
                "arp_hwsrc": arp_hwsrc,
                "eth_arp_mismatch": eth_src != arp_hwsrc,
                "from_local_server": is_outgoing_request,
            },
        )
        display = (f"arp.src.proto_ipv4 == {source_ip} && arp.dst.proto_ipv4 == {dest_ip}"
                   f" && arp.opcode == {frame[21]}")
    elif (len(frame) >= SNAPLEN and frame[12:15] == b'\x08\x00\x45' and frame[23] == 6
          and socket.inet_ntoa(frame[26:30]) == scope.peer and socket.inet_ntoa(frame[30:34]) == scope.target):
        src, dst = struct.unpack_from("!HH", frame, 34)
        if dst not in (22, http_port):
            return None
        flags = [name for bit, name in ((2, "SYN"), (4, "RST"), (1, "FIN"), (16, "ACK")) if frame[47] & bit]
        fields.update(src_port=src, dst_port=dst, tcp_flags=flags)
        display = f"ip.src == {scope.peer} && ip.dst == {scope.target} && tcp.dstport == {dst}"
        if "SYN" in flags or "RST" in flags or "FIN" in flags:
            protocol, layer = "TCP", 4
            flag = next(f for f in flags if f in ("SYN", "RST", "FIN"))
            display += f" && tcp.flags.{flag.lower() if flag != 'RST' else 'reset'} == 1"
        else:
            tcp_size = (frame[46] >> 4) * 4
            if tcp_size < 20 or int.from_bytes(frame[16:18], "big") <= 20 + tcp_size:
                return None
            protocol, layer = ("HTTP", 7) if dst == http_port else ("SSH", 4)
            fields["metadata"] = {"classification": "destination_port_only"}
            display += " && tcp.len > 0"
    else:
        return None
    seconds, micros = header.getts()
    return dict(schema_version="2.0", packet_id=str(uuid.uuid4()),
                timestamp=datetime.fromtimestamp(seconds + micros / 1e6, timezone.utc).isoformat(),
                capture_node="target-server", iface=iface, osi_layer=layer, protocol=protocol,
                src_ip=source_ip, dst_ip=dest_ip, length_bytes=header.getlen(),
                verdict="OBSERVED", wireshark_filter=display, **fields)


def forward_arp_to_local_defense(defense_url, packet):
    """Best-effort local delivery of ARP metadata to M1 Defense Agent for low-latency FSM/EWMA."""
    if not defense_url or packet.get("protocol") != "ARP":
        return
    parsed = urllib.parse.urlparse(defense_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 18080
    meta = packet.get("metadata") or {}
    payload = {
        "arp_opcode": packet.get("arp_opcode"),
        "src_ip": packet.get("src_ip"),
        "dst_ip": packet.get("dst_ip"),
        "src_mac": packet.get("src_mac"),
        "dst_mac": packet.get("dst_mac"),
        "eth_src": meta.get("eth_src"),
        "from_local_server": bool(meta.get("from_local_server", False)),
    }
    connection = http.client.HTTPConnection(host, port, timeout=0.2)
    try:
        connection.request(
            "POST",
            "/api/internal/arp-event",
            json.dumps(payload),
            {"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        response.read(2048)
    except MONITOR_ERRORS:
        pass
    finally:
        connection.close()


def publish(scope, packets):
    connection = http.client.HTTPConnection(scope.monitor, scope.port, timeout=1)
    try:
        connection.request("POST", "/api/telemetry/packets", json.dumps({"packets": packets}),
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"/api/telemetry/packets HTTP {response.status}")
        body = json.loads(response.read(512 * 1024))
        if not isinstance(body, dict) or body.get("success") is not True or body.get("ingested_count") != len(packets):
            raise RuntimeError("God-View chưa xác nhận đủ số gói")
    finally:
        connection.close()


def run(scope, stop, http_port=18000, skip_monitor_check=False, arp_client_ip=None, defense_agent_url=None):
    import pcapy
    iface = scope.interface()
    if not skip_monitor_check:
        scope.check_monitor()
    reader = pcapy.open_live(iface, SNAPLEN, 0, 20)
    try:
        if reader.datalink() != pcapy.DLT_EN10MB:
            raise ValueError("Cần interface Ethernet, không hỗ trợ raw Wi-Fi/VLAN")
        reader.setfilter(capture_filter(scope, http_port=http_port, arp_client_ip=arp_client_ip))
        reader.setnonblock(1)
        print(f"{iface} · {scope.peer} → {scope.target} (port {http_port}) · chỉ metadata", flush=True)
        sent = lost = 0
        next_check = time.monotonic() + 5
        while not stop.wait(0.02):
            if time.monotonic() >= next_check:
                if not skip_monitor_check:
                    scope.check_monitor()
                if scope.interface() != iface:
                    raise ValueError("Interface đã đổi")
                next_check = time.monotonic() + 5
            batch = []
            for _ in range(100):
                header, frame = reader.next()
                if header is None:
                    break
                packet = event(scope, iface, header, frame, http_port=http_port, arp_client_ip=arp_client_ip)
                if packet:
                    if defense_agent_url and packet.get("protocol") == "ARP":
                        forward_arp_to_local_defense(defense_agent_url, packet)
                    if not (packet.get("metadata") or {}).get("from_local_server"):
                        batch.append(packet)
            if batch:
                try:
                    publish(scope, batch)
                    sent += len(batch)
                except MONITOR_ERRORS as exc:
                    lost += len(batch)
                    print(f"Không xác nhận được batch: {exc}", file=sys.stderr)
                print(f"God-View xác nhận {sent} · chưa xác nhận {lost} · kernel drop {reader.stats()[1]}", flush=True)
    finally:
        if hasattr(reader, "close"):
            reader.close()


if __name__ == "__main__":
    parser = arguments(__doc__)
    parser.add_argument("--http-port", type=int, default=18000, help="Cổng HTTP dịch vụ Target cần bắt gói (mặc định 18000)")
    parser.add_argument("--skip-monitor-check", action="store_true", help="Bỏ qua kiểm tra lan-3-machines (dùng cho Docker bridge)")
    parser.add_argument("--arp-client-ip", type=private_ip, default=os.getenv('CLIENT_IP'),
                        help="IP Client bị giả mạo; mặc định God-View trong LAN, CLIENT_IP trong Docker")
    parser.add_argument("--defense-agent-url", type=str, default=os.getenv("LOCAL_DEFENSE_AGENT_URL", ""),
                        help="URL cục bộ Defense Agent trên Máy 1 (vd: http://172.20.10.2:18080)")
    args = parser.parse_args()
    if not 1 <= args.http_port <= 65535:
        sys.exit("Cổng --http-port không hợp lệ")
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    try:
        import pcapy
    except ImportError:
        sys.exit("Thiếu pcapy-ng, xem integration/requirements-packets.txt")
    try:
        run(
            from_args(args),
            stop,
            http_port=args.http_port,
            skip_monitor_check=args.skip_monitor_check,
            arp_client_ip=args.arp_client_ip,
            defense_agent_url=args.defense_agent_url.strip() or None,
        )
    except MONITOR_ERRORS + (pcapy.PcapError, subprocess.SubprocessError) as error:
        sys.exit(f"Không thể giám sát Target: {error}")
