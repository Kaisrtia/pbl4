"""F3/F4-T2: bộ điều khiển phòng thủ cho Target trong LAN lab cô lập."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import re
import signal
import subprocess
import sys
import threading
import time

from lan_agent import MONITOR_ERRORS
from lan_scope import arguments, from_args
from lan_limits import TargetLimits
from lan_ssh_defense import AuthorizedKeysManager, BackdoorScanner, SshPolicyManager, find_peer_ssh_pids
from lan_ssh_audit import SshAuditStreamer

ERRORS = MONITOR_ERRORS + (subprocess.SubprocessError,)


def command(*args, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=True, timeout=0.45,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


class Firewall:
    def __init__(self, scope, iface, monitor_mac=None, ssh_user=None):
        self.scope, self.iface = scope, iface
        self.limits = TargetLimits()
        self.key_manager = AuthorizedKeysManager(ssh_user=ssh_user)
        self.ssh_policy = SshPolicyManager(scope, iface)
        self.backdoor_scanner = BackdoorScanner(self.key_manager)
        match = ("-i", iface, "-s", scope.peer, "-d", scope.target, "-p", "tcp")
        self.rules = {
            "ban": (*match, "-m", "multiport", "--dports", "22,18000",
                    "-m", "comment", "--comment", "pbl4-tv2-ban", "-j", "DROP"),
            "syn": (*match, "--dport", "18000", "--syn", "-m", "hashlimit",
                    "--hashlimit-above", "50/sec", "--hashlimit-burst", "100",
                    "--hashlimit-mode", "srcip", "--hashlimit-name", "pbl4syn",
                    "-m", "comment", "--comment", "pbl4-tv2-syn", "-j", "DROP"),
        }
        if monitor_mac and not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", monitor_mac):
            raise ValueError("MAC Máy 3 không hợp lệ")
        self.mac = monitor_mac
        self.pinned = False
        self.mac_verified = False

    def installed(self, name):
        result = command("iptables", "-C", "INPUT", *self.rules[name], check=False)
        stderr_lower = (result.stderr or "").lower()
        if result.returncode == 1 and any(
            token in stderr_lower
            for token in ("bad rule", "does a matching rule exist", "no such file or directory", "no chain/target/match")
        ):
            return False
        result.check_returncode()
        return True

    def change(self, name, enabled):
        if enabled:
            if not self.installed(name):
                command("iptables", "-I", "INPUT", *self.rules[name])
        else:
            # Remove up to 5 duplicate rules safely if an external command left duplicates.
            attempts = 0
            while self.installed(name) and attempts < 5:
                command("iptables", "-D", "INPUT", *self.rules[name])
                attempts += 1
        if self.installed(name) != enabled:
            raise RuntimeError("Không xác nhận được trạng thái iptables")
        return enabled

    def neighbor(self):
        rows = json.loads(command("ip", "-j", "neigh", "show", "to", self.scope.monitor, "dev", self.iface).stdout)
        return rows[0] if rows else {}

    def binding(self, permanent):
        row = self.neighbor()
        mismatch = row.get("lladdr") != self.mac
        if mismatch and not (permanent and self.mac_verified):
            raise RuntimeError("MAC hiện tại khác MAC tin cậy, giữ nguyên ARP")
        states = row.get("state", [])
        if permanent:
            if "PERMANENT" in states:
                if mismatch:
                    raise RuntimeError("Không thay thế Static ARP khác do quản trị viên cài")
                self.mac_verified = True
                return  # existing binding belongs to the administrator
            if not self.mac_verified and not set(states).intersection(("REACHABLE", "DELAY", "STALE", "PROBE")):
                raise RuntimeError("Chưa có ARP động hợp lệ")
            self.mac_verified = True
        elif not self.pinned:
            return
        elif "PERMANENT" not in states:
            self.pinned = False
            return
        command("ip", "neigh", "replace", self.scope.monitor, "lladdr", self.mac, "dev", self.iface,
                "nud", "permanent" if permanent else "stale")
        if permanent:
            self.pinned = True
        after = self.neighbor()
        if after.get("lladdr") != self.mac or ("PERMANENT" in after.get("state", [])) != permanent:
            raise RuntimeError("Chưa xác nhận được trạng thái ARP sau thay đổi")
        self.pinned = permanent

    def network_shield(self, enabled):
        if enabled and not self.mac:
            raise RuntimeError("Cần --monitor-mac để đồng bộ cả ARP và lọc SYN")
        previous = self.installed("syn")
        was_pinned = self.pinned
        try:
            self.change("syn", enabled)
            if self.mac and (enabled or self.pinned):
                self.binding(enabled)
        except ERRORS:
            try:
                if self.pinned != was_pinned:
                    self.binding(was_pinned)
            finally:
                self.change("syn", previous)
            raise
        return {"syn_filter": enabled, "managed_arp": self.pinned}

    def reset(self):
        start = time.monotonic()
        failed = []
        for key in self.rules:
            try:
                self.change(key, False)
            except ERRORS:
                failed.append(key)
        if self.pinned:
            try:
                self.binding(False)
            except ERRORS:
                failed.append("arp")
        try:
            self.ssh_policy.kill_active_sessions()
        except ERRORS:
            pass
        try:
            self.key_manager.restore()
        except ERRORS:
            failed.append("authorized_keys")
        try:
            self.ssh_policy.apply(False)
        except ERRORS:
            failed.append("ssh_policy")
        try:
            self.limits.apply(False)
        except ERRORS:
            failed.append("l2")
        try:
            self.backdoor_scanner.refresh_baseline()
        except ERRORS:
            pass
        elapsed = time.monotonic() - start
        return {"success": not failed and elapsed < 3, "failed": failed,
                "duration_ms": round(elapsed * 1000, 2), "scope": "target-tv2",
                "authorized_keys": self.key_manager.list_keys(),
                "authorized_keys_backup_active": self.key_manager.backup_active}

    def os_shield(self, enabled):
        ssh_state = self.ssh_policy.apply(enabled)
        limits_state = {}
        try:
            limits_state = self.limits.apply(enabled)
        except ERRORS:
            # TargetLimits applies only to ElectroShop Node.js; never block real SSH L2 enforcement if Node isn't running.
            limits_state = {}
        return {**limits_state, **ssh_state}

    def contain_ssh(self):
        self.scope.check_monitor()
        if self.scope.interface() != self.iface:
            raise RuntimeError("Interface đã đổi")
        blocked = self.change("ban", True)
        ssh_state = self.ssh_policy.apply(True)
        return {"blocked": blocked, **ssh_state}

    def dispatch(self, method, path, body):
        if method == "GET" and path == "/health":
            return 200, {"success": True, "status": "ok", "scope": "target-tv2", "blocked": self.installed("ban"),
                         "syn_filter": self.installed("syn"), "managed_arp": self.pinned,
                         "managed_l2": self.limits.saved is not None or self.ssh_policy.active,
                         "ssh_policy_active": self.ssh_policy.active,
                         "ssh_policy_mode": self.ssh_policy.mode,
                         "authorized_keys_backup_active": self.key_manager.backup_active}
        if method == "GET" and path == "/api/ssh/status":
            return 200, {
                "success": True,
                "ssh_user": self.key_manager.username,
                "authorized_keys_path": str(self.key_manager.path),
                "authorized_keys": self.key_manager.list_keys(),
                "authorized_keys_backup_active": self.key_manager.backup_active,
                "ssh_policy_active": self.ssh_policy.active,
                "ssh_policy_mode": self.ssh_policy.mode,
                "active_peer_pids": find_peer_ssh_pids(self.scope.peer),
                "blocked": self.installed("ban"),
            }
        if method == "POST" and path == "/api/ssh/contain":
            state = self.contain_ssh()
            return 200, {"success": True, **state}
        if method == "POST" and path == "/api/ssh/keys/revoke":
            fp = body.get("fingerprint")
            if not isinstance(fp, str) or not fp.startswith("SHA256:"):
                return 400, {"success": False, "message": "Fingerprint không hợp lệ (cần SHA256:...)"}
            self.scope.check_monitor()
            res = self.key_manager.revoke_by_fingerprint(fp)
            killed = self.ssh_policy.kill_active_sessions()
            return 200, {"success": True, **res, "killed_pids": killed}
        if method == "POST" and path == "/api/ssh/keys/add":
            raw_pub = body.get("public_key")
            try:
                res = self.key_manager.add_public_key(raw_pub)
            except ValueError as err:
                return 400, {"success": False, "message": str(err)}
            return 200, {"success": True, **res}
        if method == "POST" and path == "/api/ssh/backdoor-scan":
            report = self.backdoor_scanner.scan()
            return 200, {
                "success": True,
                "report": report,
                "authorized_keys": self.key_manager.list_keys(),
                "authorized_keys_backup_active": self.key_manager.backup_active,
            }
        if method == "POST" and path in ("/api/defense/l1", "/api/defense/l2"):
            if set(body) != {"enabled"} or type(body["enabled"]) is not bool:
                return 400, {"success": False}
            enabled = body["enabled"]
            if enabled:
                self.scope.check_monitor()
                if self.scope.interface() != self.iface:
                    raise RuntimeError("Interface đã đổi")
            layer = path.rsplit("/", 1)[1]
            state = self.network_shield(enabled) if layer == "l1" else self.os_shield(enabled)
            return 200, {"success": True, "layer": layer, "enabled": enabled, **state}
        if method == "POST" and path == "/api/reset":
            if body != {"source": "god-view-1-touch-reset"}:
                return 400, {"success": False}
            result = self.reset()
            return (200 if result["success"] else 503), result
        if method == "DELETE" and path == "/api/blocklist":
            return 200, {"success": True, "blocked": self.change("ban", False)}
        if method != "POST" or path not in ("/api/blocklist/block", "/api/blocklist/unblock"):
            return 404, {"success": False}
        block = path == "/api/blocklist/block"
        if (body.get("schema_version") != "2.0" or body.get("action") != ("BLOCK" if block else "UNBLOCK")
                or body.get("enforcement") not in ("BOTH", "L1_IPTABLES")
                or body.get("source") not in ("MANUAL_ADMIN", "AUTO_RULE")):
            return 400, {"success": False}
        if body.get("ip") != self.scope.peer:
            return 403, {"success": False}
        if block:
            self.scope.check_monitor()
            if self.scope.interface() != self.iface:
                raise RuntimeError("Interface đã đổi")
        return 200, {"success": True, "blocked": self.change("ban", block)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def handle_command(self):
        firewall = self.server.firewall
        status, data = 403, {"success": False}
        if self.client_address[0] == firewall.scope.monitor and "Origin" not in self.headers:
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if "Transfer-Encoding" in self.headers or not 0 <= size <= 4096:
                    raise ValueError()
                body = {}
                if self.command == "POST":
                    if self.headers.get_content_type() != "application/json":
                        raise ValueError()
                    body = json.loads(self.rfile.read(size))
                    if not isinstance(body, dict):
                        raise ValueError()
            except (ValueError, OSError, RecursionError):
                status = 400
            else:
                try:
                    status, data = firewall.dispatch(self.command, self.path, body)
                except ERRORS as error:
                    print(f"Không xác nhận được thao tác: {error}", file=sys.stderr)
                    status = 503
        output = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(output)))
        self.end_headers()
        self.wfile.write(output)

    do_POST = do_DELETE = do_GET = handle_command


class Agent(HTTPServer):
    def verify_request(self, request, client_address):
        request.settimeout(3)
        return client_address[0] == self.firewall.scope.monitor


def main():
    parser = arguments(__doc__)
    parser.add_argument("--syn-filter", action="store_true")
    parser.add_argument("--monitor-mac", type=str.lower, help="Ghim ARP Máy 3 nếu MAC động đã khớp")
    parser.add_argument("--ssh-user", type=str, default=None, help="User Linux sở hữu authorized_keys cần bảo vệ")
    parser.add_argument("--no-ssh-audit", action="store_true", help="Tắt luồng đọc log SSH Fingerprint/command nền")
    args = parser.parse_args()
    scope = from_args(args)
    scope.check_monitor()
    firewall = Firewall(scope, scope.interface(), args.monitor_mac, ssh_user=args.ssh_user)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    ssh_audit = None
    if not args.no_ssh_audit:
        ssh_audit = SshAuditStreamer(scope.monitor, scope.port, stop)
    with Agent((scope.target, 18080), Handler) as server:
        server.timeout = 0.2
        server.firewall = firewall
        firewall.installed("ban")
        try:
            firewall.change("syn", args.syn_filter)
            if args.monitor_mac:
                firewall.binding(True)
            if ssh_audit:
                ssh_audit.start()
            print(
                f"TV2 Defense Agent · {scope.target}:18080 · Monitor {scope.monitor} · "
                f"SSH Guard + Audit ON · Keys {firewall.key_manager.path}",
                flush=True,
            )
            while not stop.is_set():
                server.handle_request()
        finally:
            if ssh_audit:
                ssh_audit.stop()
            result = firewall.reset()
            print(json.dumps(result), flush=True)
            if not result["success"]:
                raise RuntimeError("Cần kiểm tra lại baseline của Target")


if __name__ == "__main__":
    try:
        main()
    except ERRORS as error:
        sys.exit(f"Không chạy được Defense Agent: {error}")
