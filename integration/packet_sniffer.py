"""F2-T2 Live Packet Sniffer Agent (Scapy / tcpdump -> God-View POST /api/telemetry/packets).

Chạy trực tiếp trên card mạng LAN thật của Máy 1 (Target Server) để bắt gói tin thật
(ARP, TCP SYN/RST, SSH, HTTP), chuẩn hóa theo JSON Schema v2 (CapturedPacketEvent)
và đẩy batch thời gian thực về God-View Monitor (Máy 3) theo luồng:
    Đọc (Capture) -> Phân tích (Detection Rules Engine) -> Đánh chặn (Block/Drop).
"""

from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime, timezone
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid


HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
TCP_FLAG_MAP = [
    ("F", "FIN"),
    ("S", "SYN"),
    ("R", "RST"),
    ("P", "PSH"),
    ("A", "ACK"),
    ("U", "URG"),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def extract_http_request(raw_bytes: bytes) -> tuple[str | None, str | None, str]:
    """Tách HTTP method, path và payload preview an toàn từ TCP payload thật."""
    if not raw_bytes:
        return None, None, ""
    text = raw_bytes[:512].decode("utf-8", errors="replace")
    first_line = text.splitlines()[0].strip() if text.splitlines() else ""
    parts = first_line.split()
    method = None
    path = None
    if len(parts) >= 2 and parts[0] in HTTP_METHODS and parts[1].startswith("/"):
        method = parts[0]
        path = parts[1][:180]
    # Trích xuất body nếu có (sau \r\n\r\n)
    body_preview = ""
    if "\r\n\r\n" in text:
        body_preview = text.split("\r\n\r\n", 1)[1].strip()[:160]
    preview = body_preview or first_line[:160]
    return method, path, preview


def decode_tcp_flags(flag_str: str) -> list[str]:
    upper = str(flag_str or "").upper()
    out: list[str] = []
    for short, full in TCP_FLAG_MAP:
        if short in upper or full in upper:
            out.append(full)
    return out


def build_wireshark_filter(
    *,
    protocol: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int | None = None,
    tcp_flags: list[str] | None = None,
    arp_opcode: str | None = None,
    http_path: str | None = None,
) -> str:
    proto = protocol.upper()
    if proto == "ARP":
        if arp_opcode == "REPLY":
            return f"arp.opcode == 2 && arp.src.proto_ipv4 == {src_ip}"
        return f"arp && (arp.src.proto_ipv4 == {src_ip} || arp.dst.proto_ipv4 == {dst_ip})"
    if proto == "TCP":
        flags = [f.upper() for f in (tcp_flags or [])]
        if "RST" in flags:
            return f"tcp.flags.reset == 1 && ip.src == {src_ip}"
        if "SYN" in flags and "ACK" not in flags:
            return f"tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == {src_ip}"
        if dst_port:
            return f"tcp.port == {dst_port} && ip.addr == {src_ip}"
        return f"tcp && ip.src == {src_ip}"
    if proto == "SSH" or dst_port == 22:
        return f"tcp.port == 22 && ip.src == {src_ip}"
    if proto == "HTTP":
        if http_path:
            clean = http_path.split("?", 1)[0].replace('"', "")
            return f'http.request && ip.src == {src_ip} && http.request.uri contains "{clean}"'
        return f"http && ip.src == {src_ip}"
    return f"ip.src == {src_ip} && ip.dst == {dst_ip}"


def build_packet_event(
    *,
    iface: str,
    osi_layer: int,
    protocol: str,
    src_ip: str,
    dst_ip: str,
    length_bytes: int,
    src_port: int | None = None,
    dst_port: int | None = None,
    src_mac: str | None = None,
    dst_mac: str | None = None,
    tcp_flags: list[str] | None = None,
    arp_opcode: str | None = None,
    http_method: str | None = None,
    http_path: str | None = None,
    payload_preview: str | None = None,
    verdict: str = "OBSERVED",
    capture_node: str = "target-server",
    metadata: dict | None = None,
) -> dict:
    """Tạo bản tin CapturedPacketEvent chuẩn JSON Schema v2 (shared/schemas/lan-v2.schema.json)."""
    event: dict = {
        "schema_version": "2.0",
        "packet_id": f"pcap-{uuid.uuid4().hex[:12]}",
        "timestamp": utc_now_iso(),
        "capture_node": capture_node,
        "iface": iface,
        "osi_layer": osi_layer,
        "protocol": protocol.upper(),
        "src_ip": src_ip,
        "src_port": src_port,
        "src_mac": src_mac,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "dst_mac": dst_mac,
        "length_bytes": max(0, int(length_bytes)),
        "tcp_flags": tcp_flags if tcp_flags is not None else [],
        "arp_opcode": arp_opcode,
        "http_method": http_method,
        "http_path": http_path,
        "verdict": verdict,
        "matched_rule_id": None,
        "blocked_by_layer": None,
        "wireshark_filter": build_wireshark_filter(
            protocol=protocol,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            arp_opcode=arp_opcode,
            http_path=http_path,
        ),
    }
    if payload_preview:
        event["payload_preview"] = payload_preview[:180]
    if metadata:
        event["metadata"] = metadata
    return event


_TCPDUMP_TCP_RE = re.compile(
    r"IP\s+(\d+\.\d+\.\d+\.\d+)\.(\d+)\s+>\s+(\d+\.\d+\.\d+\.\d+)\.(\d+):\s+Flags\s+\[([^\]]+)\].*length\s+(\d+)"
)
_TCPDUMP_ARP_REPLY_RE = re.compile(
    r"ARP,\s+Reply\s+(\d+\.\d+\.\d+\.\d+)\s+is-at\s+([0-9a-fA-F:]{17}).*length\s+(\d+)"
)
_TCPDUMP_ARP_REQ_RE = re.compile(
    r"ARP,\s+Request\s+who-has\s+(\d+\.\d+\.\d+\.\d+)\s+tell\s+(\d+\.\d+\.\d+\.\d+).*length\s+(\d+)"
)


def parse_tcpdump_line(line: str, iface: str = "eth0", target_port: int = 18000, attacker_ip: str = "") -> dict | None:
    """Phân tích 1 dòng output từ `tcpdump -l -nn -i <iface>` sang CapturedPacketEvent v2."""
    m_arp_rep = _TCPDUMP_ARP_REPLY_RE.search(line)
    if m_arp_rep:
        src_ip, src_mac, length = m_arp_rep.group(1), m_arp_rep.group(2).lower(), int(m_arp_rep.group(3))
        is_suspicious = bool(attacker_ip and src_ip == attacker_ip)
        return build_packet_event(
            iface=iface,
            osi_layer=2,
            protocol="ARP",
            src_ip=src_ip,
            dst_ip="255.255.255.255",
            src_mac=src_mac,
            length_bytes=length,
            arp_opcode="REPLY",
            payload_preview=f"ARP Reply {src_ip} is-at {src_mac}",
            verdict="FLAGGED" if is_suspicious else "OBSERVED",
            metadata={"capture_engine": "tcpdump", "spoofed": is_suspicious},
        )

    m_arp_req = _TCPDUMP_ARP_REQ_RE.search(line)
    if m_arp_req:
        dst_ip, src_ip, length = m_arp_req.group(1), m_arp_req.group(2), int(m_arp_req.group(3))
        return build_packet_event(
            iface=iface,
            osi_layer=2,
            protocol="ARP",
            src_ip=src_ip,
            dst_ip=dst_ip,
            length_bytes=length,
            arp_opcode="REQUEST",
            payload_preview=f"ARP Request who-has {dst_ip} tell {src_ip}",
            metadata={"capture_engine": "tcpdump"},
        )

    m_tcp = _TCPDUMP_TCP_RE.search(line)
    if m_tcp:
        src_ip, src_port = m_tcp.group(1), int(m_tcp.group(2))
        dst_ip, dst_port = m_tcp.group(3), int(m_tcp.group(4))
        flags = decode_tcp_flags(m_tcp.group(5))
        length = int(m_tcp.group(6))
        proto = "SSH" if (dst_port == 22 or src_port == 22) else "TCP"
        return build_packet_event(
            iface=iface,
            osi_layer=4,
            protocol=proto,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            length_bytes=length,
            tcp_flags=flags,
            payload_preview=f"{proto} [{','.join(flags)}] len={length}",
            metadata={"capture_engine": "tcpdump", "target_port": target_port},
        )
    return None


class PacketBatchSender:
    """Gom nhóm gói tin bắt được và gửi batch HTTP POST về God-View /api/telemetry/packets."""

    def __init__(
        self,
        endpoint: str,
        *,
        batch_size: int = 25,
        flush_interval: float = 0.25,
        max_queue: int = 500,
        timeout: float = 1.5,
    ) -> None:
        self.endpoint = endpoint
        self.batch_size = max(1, batch_size)
        self.flush_interval = max(0.05, flush_interval)
        self.timeout = timeout
        self._queue: deque[dict] = deque(maxlen=max_queue)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.sent_batches = 0
        self.sent_packets = 0
        self.dropped_batches = 0

    def enqueue(self, packet: dict) -> None:
        should_flush = False
        with self._lock:
            self._queue.append(packet)
            if len(self._queue) >= self.batch_size:
                should_flush = True
        if should_flush:
            self.flush_once()

    def flush_once(self) -> int:
        batch: list[dict] = []
        with self._lock:
            while self._queue and len(batch) < self.batch_size:
                batch.append(self._queue.popleft())
        if not batch:
            return 0
        payload = json.dumps({"packets": batch}).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                if 200 <= resp.status < 300:
                    self.sent_batches += 1
                    self.sent_packets += len(batch)
                    return len(batch)
        except (urllib.error.URLError, TimeoutError, OSError):
            self.dropped_batches += 1
        return 0

    def start(self) -> None:
        if self._thread is not None:
            return

        def _worker() -> None:
            while not self._stop.wait(self.flush_interval):
                self.flush_once()
            self.flush_once()

        self._thread = threading.Thread(target=_worker, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def run_scapy_sniffer(args: argparse.Namespace, sender: PacketBatchSender, stop_event: threading.Event) -> None:
    from scapy.all import ARP, Ether, IP, Raw, TCP, sniff  # type: ignore

    bpf = f"arp or tcp port {args.target_port} or tcp port 22 or (tcp[tcpflags] & (tcp-syn|tcp-rst) != 0)"
    print(f"[SNIFFER] Scapy active on iface={args.iface} | BPF='{bpf}' -> {args.endpoint}", flush=True)

    def handle_packet(pkt) -> None:
        src_mac = pkt[Ether].src.lower() if pkt.haslayer(Ether) else None
        dst_mac = pkt[Ether].dst.lower() if pkt.haslayer(Ether) else None
        length = len(pkt)

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            op = "REPLY" if int(arp.op) == 2 else "REQUEST"
            src_ip = str(arp.psrc)
            dst_ip = str(arp.pdst)
            is_suspicious = bool(op == "REPLY" and args.attacker_ip and src_ip == args.attacker_ip)
            ev = build_packet_event(
                iface=args.iface,
                osi_layer=2,
                protocol="ARP",
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_mac=str(arp.hwsrc).lower(),
                dst_mac=str(arp.hwdst).lower(),
                length_bytes=length,
                arp_opcode=op,
                payload_preview=f"ARP {op} {src_ip} ({arp.hwsrc}) -> {dst_ip}",
                verdict="FLAGGED" if is_suspicious else "OBSERVED",
                metadata={"capture_engine": "scapy", "spoofed": is_suspicious},
            )
            sender.enqueue(ev)
            return

        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            ip_layer = pkt[IP]
            tcp_layer = pkt[TCP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            flags = decode_tcp_flags(str(tcp_layer.flags))
            raw_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""

            http_method, http_path, preview = extract_http_request(raw_bytes)
            if http_method and http_path:
                proto = "HTTP"
                osi = 7
            elif dst_port == 22 or src_port == 22:
                proto = "SSH"
                osi = 4
            else:
                proto = "TCP"
                osi = 4

            ev = build_packet_event(
                iface=args.iface,
                osi_layer=osi,
                protocol=proto,
                src_ip=src_ip,
                src_port=src_port,
                src_mac=src_mac,
                dst_ip=dst_ip,
                dst_port=dst_port,
                dst_mac=dst_mac,
                length_bytes=length,
                tcp_flags=flags,
                http_method=http_method,
                http_path=http_path,
                payload_preview=preview or f"{proto} [{','.join(flags)}] {src_ip}:{src_port} -> {dst_ip}:{dst_port}",
                metadata={"capture_engine": "scapy"},
            )
            sender.enqueue(ev)

    sniff(
        iface=args.iface,
        filter=bpf,
        prn=handle_packet,
        store=False,
        stop_filter=lambda _: stop_event.is_set(),
    )


def run_tcpdump_sniffer(args: argparse.Namespace, sender: PacketBatchSender, stop_event: threading.Event) -> None:
    bpf = f"arp or tcp port {args.target_port} or tcp port 22"
    cmd = ["tcpdump", "-l", "-nn", "-i", args.iface, bpf]
    print(f"[SNIFFER] tcpdump fallback active: {' '.join(cmd)} -> {args.endpoint}", flush=True)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if stop_event.is_set():
                break
            ev = parse_tcpdump_line(line, iface=args.iface, target_port=args.target_port, attacker_ip=args.attacker_ip)
            if ev:
                sender.enqueue(ev)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_dry_run_sniffer(args: argparse.Namespace, sender: PacketBatchSender, stop_event: threading.Event) -> None:
    print(f"[SNIFFER] Dry-run mode emitting sample CapturedPacketEvent v2 -> {args.endpoint}", flush=True)
    samples = [
        build_packet_event(
            iface=args.iface,
            osi_layer=7,
            protocol="HTTP",
            src_ip=args.target_ip,
            dst_ip=args.target_ip,
            dst_port=args.target_port,
            length_bytes=168,
            http_method="GET",
            http_path="/api/products",
            payload_preview="GET /api/products HTTP/1.1",
            metadata={"capture_engine": "dry-run"},
        ),
        build_packet_event(
            iface=args.iface,
            osi_layer=4,
            protocol="TCP",
            src_ip=args.attacker_ip or "192.168.1.102",
            src_port=51234,
            dst_ip=args.target_ip or "192.168.1.101",
            dst_port=args.target_port,
            length_bytes=60,
            tcp_flags=["SYN"],
            payload_preview="TCP [SYN] dry-run probe",
            metadata={"capture_engine": "dry-run"},
        ),
    ]
    idx = 0
    while not stop_event.is_set():
        sample = dict(samples[idx % len(samples)])
        sample["packet_id"] = f"pcap-{uuid.uuid4().hex[:12]}"
        sample["timestamp"] = utc_now_iso()
        sender.enqueue(sample)
        idx += 1
        stop_event.wait(2.5)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PBL4 F2-T2 Live Packet Sniffer Agent")
    parser.add_argument("--iface", default=os.environ.get("NET_IFACE", "eth0"))
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("GODVIEW_PACKETS_URL", "http://127.0.0.1:4000/api/telemetry/packets"),
    )
    parser.add_argument("--target-ip", default=os.environ.get("TARGET_IP", "192.168.1.101"))
    parser.add_argument("--target-port", type=int, default=int(os.environ.get("TARGET_PORT", "18000")))
    parser.add_argument("--attacker-ip", default=os.environ.get("ATTACKER_IP", ""))
    parser.add_argument("--batch-size", type=int, default=25)
    parser.add_argument("--flush-interval", type=float, default=0.25)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    stop_event = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop_event.set())
        except ValueError:
            pass

    sender = PacketBatchSender(
        args.endpoint,
        batch_size=args.batch_size,
        flush_interval=args.flush_interval,
    )
    sender.start()
    try:
        if args.dry_run:
            run_dry_run_sniffer(args, sender, stop_event)
        else:
            try:
                run_scapy_sniffer(args, sender, stop_event)
            except ImportError:
                print("[SNIFFER] Scapy chua duoc cai dat; chuyen sang tcpdump fallback.", flush=True)
                run_tcpdump_sniffer(args, sender, stop_event)
    finally:
        sender.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
