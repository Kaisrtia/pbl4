"""F1-T2: gửi telemetry Máy 1 hoặc kiểm tra heartbeat ba máy qua God-View."""
import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time

from host_agent import PollSchedule, collect, publish


APP_DIR = Path(__file__).resolve().parents[1] / "target-app/server"
MONITOR_ERRORS = (OSError, http.client.HTTPException, RuntimeError, ValueError, KeyError, TypeError)


def monitor_request(host, port, method, path, timeout=6):
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.connect()
        local_ip = connection.sock.getsockname()[0]
        connection.request(method, path)
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"{path} trả HTTP {response.status}")
        body = json.loads(response.read(65536))
        if not isinstance(body, dict) or body.get("success") is not True:
            raise ValueError(f"Phản hồi không hợp lệ từ {path}")
        data = body["heartbeat" if method == "POST" else "lan_config"]
        if data["schema_version"] != "2.0" or data["deployment_mode"] != "lan-3-machines":
            raise ValueError("God-View cần cấu hình LAN 3 máy theo schema 2.0")
        return local_ip, data
    finally:
        connection.close()


def check_lan(host, port):
    """Ask the monitor to probe its configured services, including the host agent sighting."""
    local_ip, heartbeat = monitor_request(host, port, "POST", "/api/lan/probe")
    print(f"Máy hiện tại {local_ip} → God-View {host}:{port}")
    machines = heartbeat["machines"]
    if len({machines[role]["ip"] for role in ("target", "attacker", "monitor")}) < 3:
        print("Các vai trò dùng chung IP. Kết quả chỉ xác nhận dịch vụ trên cấu hình hiện tại.")
    ready = True
    for role in ("target", "attacker", "monitor"):
        machine = machines[role]
        print(f"{role} {machine['ip']} · {machine['status']}")
        ready = ready and machine["status"] == "ONLINE"
        for service in machine["services"]:
            print(f"  {service['name']} · {service['status']}")
    target_services = machines["target"]["services"]
    return ready and any(service["name"] == "Host Telemetry Agent" and service["status"] == "ONLINE"
                         for service in target_services)


def send_sample(host, port, previous):
    # The route to the monitor identifies the source even on hosts with several NICs.
    local_ip, config = monitor_request(host, port, "GET", "/api/lan/config")
    endpoints = config["endpoints"]
    if endpoints["target_ip"] != local_ip:
        raise ValueError(f"Máy này dùng IP {local_ip}, God-View đang đặt Target là {endpoints['target_ip']}")
    client_ip = str(ipaddress.IPv4Address(endpoints["client_ip"]))
    sample, counters = collect("target-server", client_ip, local_ip, os.getenv("HOST_AGENT_PEER_MAC"),
                               previous, application_dir=APP_DIR)
    publish(sample, host, port)
    print(f"{sample['timestamp']} · {local_ip} → {host}:{port} · HTTP 200 · "
          f"Node trong target-app/server: {sample['metrics']['process_count']}", flush=True)
    return counters, sample["metrics"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--godview-ip", default=os.getenv("GODVIEW_IP"), type=ipaddress.IPv4Address,
                        required=not os.getenv("GODVIEW_IP"), help="IPv4 của Máy 3")
    parser.add_argument("--godview-port", type=int, default=os.getenv("GODVIEW_PORT", "4000"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Kiểm tra ba máy từ Monitor rồi thoát")
    mode.add_argument("--once", action="store_true", help="Gửi một mẫu từ Máy 1 rồi thoát")
    args = parser.parse_args()
    host, port = str(args.godview_ip), args.godview_port
    if not 1 <= port <= 65535:
        parser.error("Cổng phải từ 1 đến 65535")
    if args.check:
        try:
            return 0 if check_lan(host, port) else 1
        except MONITOR_ERRORS as exc:
            parser.exit(2, f"Không kiểm tra được heartbeat: {exc}\n")
    if not sys.platform.startswith("linux"):
        parser.error("Thu thập telemetry yêu cầu Linux có procfs")
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    counters = None
    schedule = PollSchedule()
    while not stop.is_set():
        started = time.monotonic()
        try:
            counters, metrics = send_sample(host, port, counters)
        except MONITOR_ERRORS as exc:
            print(f"Chưa gửi được telemetry: {exc}", file=sys.stderr)
            if args.once:
                return 1
            delay = 5
        else:
            if args.once:
                return 0
            delay = schedule.delay(metrics, started)
        stop.wait(delay)
    return 0


if __name__ == "__main__":
    sys.exit(main())
