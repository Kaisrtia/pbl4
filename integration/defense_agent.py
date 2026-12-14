"""F3-T2 Target Defense Control Agent (:18080) — Dynamic iptables IP Blocking & L1/L2 Control.

Chạy trên Máy 1 (Target Server - Native Linux) để nhận lệnh tức thời từ God-View Monitor (Máy 3):
  - GET  /health                  -> Kiểm tra trạng thái sống (LAN Heartbeat)
  - GET  /api/blocklist           -> Danh sách IP đang bị chặn ở tầng Mạng (iptables)
  - POST /api/blocklist/block     -> Thêm rule DROP vào chain PBL4_DYNAMIC_BLOCK
  - POST /api/blocklist/unblock   -> Xóa rule DROP theo IP nguồn
  - DELETE /api/blocklist         -> Flush toàn bộ chain PBL4_DYNAMIC_BLOCK
  - POST /api/defense/l1          -> Bật/tắt Khiên L1 (l1-enable.sh / l1-disable.sh)
  - POST /api/defense/l2          -> Bật/tắt Khiên L2 (l2-enable.sh / l2-disable.sh)
  - POST /api/reset               -> Khôi phục sạch iptables/L1/L2/ARP trong < 1s (1-Touch Reset)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time


CHAIN_DYNAMIC_BLOCK = "PBL4_DYNAMIC_BLOCK"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFENSE_DIR = REPO_ROOT / "target-app" / "defense"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_ipv4(raw_ip: str) -> str:
    cleaned = str(raw_ip or "").strip().replace("::ffff:", "")
    addr = ipaddress.IPv4Address(cleaned)
    return str(addr)


class IptablesDefenseController:
    """Điều phối chặn/gỡ IP bằng iptables chain riêng & kích hoạt script L1/L2 an toàn."""

    def __init__(
        self,
        *,
        iface: str = "eth0",
        target_port: int = 18000,
        client_ip: str = "",
        client_mac: str = "",
        whitelist_ips: list[str] | None = None,
        dry_run: bool = False,
    ) -> None:
        self.iface = iface
        self.target_port = target_port
        self.client_ip = client_ip
        self.client_mac = client_mac
        self.dry_run = dry_run
        self._lock = threading.Lock()
        self.whitelist_ips: set[str] = {"127.0.0.1"}
        for ip in whitelist_ips or []:
            try:
                self.whitelist_ips.add(validate_ipv4(ip))
            except ValueError:
                pass
        self.blocked: dict[str, dict] = {}
        self.l1_active = False
        self.l2_active = False
        self.executed_commands: list[list[str]] = []

    def _run_cmd(self, cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> tuple[int, str]:
        self.executed_commands.append(cmd)
        if self.dry_run:
            return 0, f"[dry-run] {' '.join(cmd)}"
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=merged_env)
        if check and proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"Command failed: {' '.join(cmd)}")
        return proc.returncode, (proc.stdout or proc.stderr).strip()

    def _ensure_chain(self) -> None:
        rc, _ = self._run_cmd(["iptables", "-L", CHAIN_DYNAMIC_BLOCK, "-n"], check=False)
        if rc != 0:
            self._run_cmd(["iptables", "-N", CHAIN_DYNAMIC_BLOCK], check=False)
        rc_jump, _ = self._run_cmd(["iptables", "-C", "INPUT", "-j", CHAIN_DYNAMIC_BLOCK], check=False)
        if rc_jump != 0:
            self._run_cmd(["iptables", "-I", "INPUT", "1", "-j", CHAIN_DYNAMIC_BLOCK], check=False)

    def block_ip(self, raw_ip: str, *, reason: str = "", source: str = "MANUAL_ADMIN", rule_id: str | None = None) -> dict:
        ip = validate_ipv4(raw_ip)
        with self._lock:
            if ip in self.whitelist_ips:
                raise PermissionError(f"IP {ip} nam trong Monitor/Target Whitelist — tu choi chan.")
            self._ensure_chain()
            rc_exists, _ = self._run_cmd(
                ["iptables", "-C", CHAIN_DYNAMIC_BLOCK, "-s", ip, "-j", "DROP"],
                check=False,
            )
            if rc_exists != 0 or self.dry_run:
                self._run_cmd(["iptables", "-I", CHAIN_DYNAMIC_BLOCK, "1", "-s", ip, "-j", "DROP"], check=True)
            entry = {
                "ip": ip,
                "reason": reason or "Blocked by God-View Monitor",
                "source": source,
                "rule_id": rule_id,
                "chain": CHAIN_DYNAMIC_BLOCK,
                "blocked_at": self.blocked.get(ip, {}).get("blocked_at") or utc_now_iso(),
            }
            self.blocked[ip] = entry
            return dict(entry)

    def unblock_ip(self, raw_ip: str) -> dict:
        ip = validate_ipv4(raw_ip)
        with self._lock:
            existed = ip in self.blocked
            self.blocked.pop(ip, None)
            if self.dry_run:
                self._run_cmd(["iptables", "-D", CHAIN_DYNAMIC_BLOCK, "-s", ip, "-j", "DROP"], check=False)
            else:
                # Xóa mọi bản sao rule DROP cho IP này nếu có
                for _ in range(5):
                    rc, _ = self._run_cmd(["iptables", "-D", CHAIN_DYNAMIC_BLOCK, "-s", ip, "-j", "DROP"], check=False)
                    if rc != 0:
                        break
            return {"ip": ip, "removed": existed}

    def clear_blocklist(self) -> int:
        with self._lock:
            count = len(self.blocked)
            self.blocked.clear()
            self._run_cmd(["iptables", "-F", CHAIN_DYNAMIC_BLOCK], check=False)
            return count

    def set_l1(self, enabled: bool) -> dict:
        script = DEFENSE_DIR / ("l1-enable.sh" if enabled else "l1-disable.sh")
        env = {
            "NET_IFACE": self.iface,
            "SERVER_PORT": str(self.target_port),
            "CLIENT_IP": self.client_ip or "127.0.0.1",
            "CLIENT_MAC": self.client_mac or "",
        }
        with self._lock:
            _, out = self._run_cmd(["bash", str(script)], env=env, check=not self.dry_run)
            self.l1_active = enabled
            return {"layer": "l1", "enabled": self.l1_active, "output": out}

    def set_l2(self, enabled: bool) -> dict:
        script = DEFENSE_DIR / ("l2-enable.sh" if enabled else "l2-disable.sh")
        with self._lock:
            _, out = self._run_cmd(["bash", str(script)], check=not self.dry_run)
            self.l2_active = enabled
            return {"layer": "l2", "enabled": self.l2_active, "output": out}

    def reset_all(self) -> dict:
        start = time.monotonic()
        cleared_ips = self.clear_blocklist()
        with self._lock:
            # Gỡ jump rule & xóa chain tạm nếu tồn tại
            self._run_cmd(["iptables", "-D", "INPUT", "-j", CHAIN_DYNAMIC_BLOCK], check=False)
            self._run_cmd(["iptables", "-X", CHAIN_DYNAMIC_BLOCK], check=False)

        # Tắt Khiên L1 & L2 an toàn (best-effort)
        l1_out = self.set_l1(False)
        l2_out = self.set_l2(False)

        # Dọn thư mục tạm kịch bản S1/S3 nếu có
        lab_tmp = Path("/var/tmp/pbl4-lab")
        if not self.dry_run and lab_tmp.exists():
            shutil.rmtree(lab_tmp, ignore_errors=True)

        elapsed_ms = max(1, round((time.monotonic() - start) * 1000))
        return {
            "cleared_blocklist_count": cleared_ips,
            "l1_disabled": not l1_out["enabled"],
            "l2_disabled": not l2_out["enabled"],
            "elapsed_ms": elapsed_ms,
            "within_3s_sla": elapsed_ms <= 3000,
            "timestamp": utc_now_iso(),
        }

    def status(self) -> dict:
        with self._lock:
            return {
                "status": "ok",
                "service": "target-defense-agent",
                "iface": self.iface,
                "target_port": self.target_port,
                "dry_run": self.dry_run,
                "l1_active": self.l1_active,
                "l2_active": self.l2_active,
                "blocked_count": len(self.blocked),
                "blocked_ips": list(self.blocked.values()),
                "whitelist_ips": sorted(self.whitelist_ips),
                "timestamp": utc_now_iso(),
            }


def create_defense_server(host: str, port: int, controller: IptablesDefenseController) -> ThreadingHTTPServer:
    class DefenseHandler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            data = self.rfile.read(min(length, 16384)).decode("utf-8")
            return json.loads(data) if data.strip() else {}

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send(200, controller.status())
                return
            if self.path == "/api/blocklist":
                st = controller.status()
                self._send(
                    200,
                    {
                        "success": True,
                        "count": st["blocked_count"],
                        "blocked_ips": st["blocked_ips"],
                        "whitelist_ips": st["whitelist_ips"],
                    },
                )
                return
            self._send(404, {"success": False, "error": "Unknown endpoint"})

        def do_POST(self) -> None:
            try:
                body = self._read_json()
                if self.path == "/api/blocklist/block":
                    entry = controller.block_ip(
                        body.get("ip", ""),
                        reason=str(body.get("reason", "")),
                        source=str(body.get("source", "MANUAL_ADMIN")),
                        rule_id=body.get("rule_id"),
                    )
                    self._send(200, {"success": True, "entry": entry})
                    return
                if self.path == "/api/blocklist/unblock":
                    res = controller.unblock_ip(body.get("ip", ""))
                    self._send(200, {"success": True, **res})
                    return
                if self.path == "/api/defense/l1":
                    res = controller.set_l1(bool(body.get("enabled", True)))
                    self._send(200, {"success": True, **res})
                    return
                if self.path == "/api/defense/l2":
                    res = controller.set_l2(bool(body.get("enabled", True)))
                    self._send(200, {"success": True, **res})
                    return
                if self.path == "/api/reset":
                    summary = controller.reset_all()
                    self._send(200, {"success": True, "reset_summary": summary})
                    return
                self._send(404, {"success": False, "error": "Unknown endpoint"})
            except PermissionError as exc:
                self._send(400, {"success": False, "message": str(exc)})
            except ValueError as exc:
                self._send(400, {"success": False, "message": f"Du lieu khong hop le: {exc}"})
            except Exception as exc:
                self._send(500, {"success": False, "message": str(exc)})

        def do_DELETE(self) -> None:
            if self.path == "/api/blocklist":
                cleared = controller.clear_blocklist()
                self._send(200, {"success": True, "cleared_count": cleared})
                return
            self._send(404, {"success": False, "error": "Unknown endpoint"})

        def log_message(self, *_args) -> None:
            pass

    return ThreadingHTTPServer((host, port), DefenseHandler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PBL4 F3-T2 Target Defense Control Agent (iptables & L1/L2)")
    parser.add_argument("--host", default=os.environ.get("TARGET_AGENT_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("TARGET_AGENT_PORT", "18080")))
    parser.add_argument("--iface", default=os.environ.get("NET_IFACE", "eth0"))
    parser.add_argument("--target-port", type=int, default=int(os.environ.get("TARGET_PORT", "18000")))
    parser.add_argument("--client-ip", default=os.environ.get("CLIENT_IP", ""))
    parser.add_argument("--client-mac", default=os.environ.get("CLIENT_MAC", ""))
    parser.add_argument("--whitelist", default=os.environ.get("MONITOR_WHITELIST_IPS", "127.0.0.1"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    whitelist = [item.strip() for item in args.whitelist.split(",") if item.strip()]
    controller = IptablesDefenseController(
        iface=args.iface,
        target_port=args.target_port,
        client_ip=args.client_ip,
        client_mac=args.client_mac,
        whitelist_ips=whitelist,
        dry_run=args.dry_run,
    )
    server = create_defense_server(args.host, args.port, controller)
    print(
        f"[DEFENSE-AGENT] Listening on http://{args.host}:{args.port} "
        f"(iface={args.iface}, dry_run={args.dry_run}, whitelist={sorted(controller.whitelist_ips)})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
