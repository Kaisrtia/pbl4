"""F3/F4-T2: bộ điều khiển phòng thủ cho Target trong LAN lab cô lập.

Tích hợp NUD-Aware Adaptive ARP Defense Engine (V1/V2/V3) với:
- Quản lý quyền sở hữu binding (DYNAMIC, ADMIN_STATIC, AGENT_MANUAL, AGENT_LEASE)
- Quản lý TTL Lease & phục hồi trạng thái sau crash (LeaseStore + boot_id)
- Đồng bộ trạng thái ARP Defense về God-View (/api/telemetry/arp-defense)
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import http.client
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

from arp_defense_engine import (
    ArpPacketObservation,
    DefenseAction,
    DefensePolicy,
    EwmaConfig,
    LeaseStore,
    NudSnapshot,
    create_engine,
    normalize_mac,
)
from lan_agent import MONITOR_ERRORS
from lan_scope import arguments, from_args
from lan_limits import TargetLimits
from lan_ssh_defense import AuthorizedKeysManager, BackdoorScanner, SshPolicyManager, find_peer_ssh_pids
from lan_ssh_audit import SshAuditStreamer

ERRORS = MONITOR_ERRORS + (subprocess.SubprocessError,)


def command(*args, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=True, timeout=0.45,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})


def _parse_nud_snapshot(ip, iface, row, now_mono):
    if not isinstance(row, dict):
        return NudSnapshot(timestamp=now_mono, ip=ip, iface=iface, lladdr=None, states=())
    states = tuple(str(s).upper() for s in (row.get("state") or []))
    lladdr = normalize_mac(row.get("lladdr"))
    confirmed = row.get("confirmed")
    used = row.get("used")
    return NudSnapshot(
        timestamp=now_mono,
        ip=ip,
        iface=iface,
        lladdr=lladdr,
        states=states,
        confirmed_sec=float(confirmed) if isinstance(confirmed, (int, float)) else None,
        used_sec=float(used) if isinstance(used, (int, float)) else None,
    )


class Firewall:
    def __init__(
        self,
        scope,
        iface,
        monitor_mac=None,
        ssh_user=None,
        *,
        arp_mode="v3",
        lease_ttl_sec=60.0,
        auto_protect=False,
        state_file=None,
        ewma_config=None,
    ):
        self.scope, self.iface = scope, iface
        self.limits = TargetLimits()
        self.key_manager = AuthorizedKeysManager(ssh_user=ssh_user)
        self.ssh_policy = SshPolicyManager(scope, iface)
        self.backdoor_scanner = BackdoorScanner(self.key_manager)
        self._lock = threading.RLock()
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
        self.arp_mode = arp_mode
        self.lease_store = LeaseStore(Path(state_file)) if state_file else None
        self.arp_engine = create_engine(
            mode=arp_mode,
            monitored_ip=scope.monitor,
            iface=iface,
            monitor_mac=monitor_mac,
            policy=DefensePolicy(auto_protect=auto_protect, lease_ttl_sec=lease_ttl_sec),
            ewma_config=ewma_config or EwmaConfig(),
            lease_store=self.lease_store,
        )
        self._last_tick_mono = 0.0
        self._last_publish_mono = 0.0
        self._last_published_sig = ""

    def _sync_engine_flags(self):
        self.arp_engine.mac_verified = self.mac_verified
        if self.mac_verified and self.mac:
            self.arp_engine.verified_mac = self.mac
        self.arp_engine.pinned = self.pinned

    def _pull_engine_flags(self):
        self.mac_verified = self.arp_engine.mac_verified
        self.pinned = self.arp_engine.pinned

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
        with self._lock:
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
        rows = json.loads(command("ip", "-j", "-s", "neigh", "show", "to", self.scope.monitor, "dev", self.iface).stdout)
        return rows[0] if rows else {}

    def _apply_kernel_binding(self, permanent, mac_addr):
        command("ip", "neigh", "replace", self.scope.monitor, "lladdr", mac_addr, "dev", self.iface,
                "nud", "permanent" if permanent else "stale")
        after = self.neighbor()
        if after.get("lladdr") != mac_addr or ("PERMANENT" in after.get("state", [])) != permanent:
            raise RuntimeError("Chưa xác nhận được trạng thái ARP sau thay đổi")

    def binding(self, permanent, *, ownership_override=None):
        with self._lock:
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
                    if not self.pinned:
                        self.arp_engine.ownership = "ADMIN_STATIC"
                    self._sync_engine_flags()
                    return  # existing binding belongs to the administrator
                if not self.mac_verified and not set(states).intersection(("REACHABLE", "DELAY", "STALE", "PROBE")):
                    raise RuntimeError("Chưa có ARP động hợp lệ")
                self.mac_verified = True
            elif not self.pinned:
                return
            elif "PERMANENT" not in states:
                self.pinned = False
                self.arp_engine.ownership = "DYNAMIC"
                self._sync_engine_flags()
                return
            self._apply_kernel_binding(permanent, self.mac)
            self.pinned = permanent
            if permanent:
                self.arp_engine.ownership = ownership_override or "AGENT_MANUAL"
                self.arp_engine.fsm_state = "PROTECTED"
            else:
                self.arp_engine.ownership = "DYNAMIC"
                self.arp_engine.lease_expires_mono = None
                self.arp_engine.lease_expires_wall = None
            self._sync_engine_flags()
            self.arp_engine._persist_lease(time.time())

    def _execute_engine_action(self, action: DefenseAction):
        if action.kind == "PIN_PERMANENT" and action.mac:
            self.mac_verified = self.arp_engine.mac_verified
            self._apply_kernel_binding(True, action.mac)
            self.pinned = True
            self._sync_engine_flags()
            self.arp_engine._persist_lease(time.time())
        elif action.kind == "ROLLBACK_STALE" and action.mac:
            self._apply_kernel_binding(False, action.mac)
            self.pinned = False
            self._sync_engine_flags()
            self.arp_engine._persist_lease(time.time())

    def reconcile_startup(self):
        """Reconcile persisted leases after restart/crash and read initial NUD state."""
        with self._lock:
            now_mono = time.monotonic()
            now_wall = time.time()
            try:
                nud = _parse_nud_snapshot(self.scope.monitor, self.iface, self.neighbor(), now_mono)
            except ERRORS:
                nud = None
            action = self.arp_engine.reconcile_startup(nud, now_mono=now_mono, now_wall=now_wall)
            self._pull_engine_flags()
            if action.kind == "ROLLBACK_STALE" and action.mac:
                self._apply_kernel_binding(False, action.mac)
                self.pinned = False
                self._sync_engine_flags()
            elif nud is not None:
                nud_action = self.arp_engine.on_nud_snapshot(nud, now_wall=now_wall)
                self._pull_engine_flags()
                if nud_action.kind in ("PIN_PERMANENT", "ROLLBACK_STALE"):
                    self._execute_engine_action(nud_action)
            return self.arp_engine.snapshot(now_mono)

    def ingest_arp_event(self, payload, now_mono=None, now_wall=None):
        """Process a local ARP packet observation from lan_packets.py (never from Attacker Controller)."""
        with self._lock:
            mono = time.monotonic() if now_mono is None else now_mono
            wall = time.time() if now_wall is None else now_wall
            obs = ArpPacketObservation(
                timestamp=mono,
                opcode=str(payload.get("arp_opcode") or "").upper(),
                sender_ip=str(payload.get("src_ip") or ""),
                sender_mac=str(payload.get("src_mac") or ""),
                target_ip=str(payload.get("dst_ip") or ""),
                eth_src=payload.get("eth_src"),
                eth_dst=payload.get("dst_mac"),
                from_local_server=bool(payload.get("from_local_server", False)),
            )
            self._sync_engine_flags()
            action = self.arp_engine.on_arp_event(obs, now_wall=wall)
            self._pull_engine_flags()
            if action.kind in ("PIN_PERMANENT", "ROLLBACK_STALE"):
                try:
                    self._execute_engine_action(action)
                except ERRORS:
                    # Keep CONFLICT alert active without claiming protection succeeded
                    self.arp_engine.fsm_state = "CONFLICT"
                    self.pinned = False
                    self._sync_engine_flags()
            return action, self.arp_engine.snapshot(mono)

    def tick(self, now_mono=None, now_wall=None):
        """Periodic 1s maintenance: poll Linux NUD, step CT-EWMA, and expire/recover leases."""
        with self._lock:
            mono = time.monotonic() if now_mono is None else now_mono
            wall = time.time() if now_wall is None else now_wall
            if self._last_tick_mono and (mono - self._last_tick_mono) < self.arp_engine.ewma_config.tick_interval_sec:
                return None
            self._last_tick_mono = mono
            self._sync_engine_flags()
            if self.mac:
                try:
                    nud = _parse_nud_snapshot(self.scope.monitor, self.iface, self.neighbor(), mono)
                    nud_action = self.arp_engine.on_nud_snapshot(nud, now_wall=wall)
                    self._pull_engine_flags()
                    if nud_action.kind in ("PIN_PERMANENT", "ROLLBACK_STALE"):
                        self._execute_engine_action(nud_action)
                except ERRORS:
                    pass
            tick_action = self.arp_engine.on_tick(mono, now_wall=wall)
            self._pull_engine_flags()
            if tick_action.kind in ("PIN_PERMANENT", "ROLLBACK_STALE"):
                try:
                    self._execute_engine_action(tick_action)
                except ERRORS:
                    pass
            return self.arp_engine.snapshot(mono)

    def arp_defense_snapshot(self, now_mono=None):
        with self._lock:
            self._sync_engine_flags()
            return self.arp_engine.snapshot(now_mono)

    def publish_arp_defense(self, snapshot, force=False):
        now_mono = time.monotonic()
        sig = json.dumps(
            (
                snapshot.get("fsm_state"),
                snapshot.get("nud_state"),
                snapshot.get("ownership"),
                snapshot.get("client_risk"),
                snapshot.get("anomaly_score"),
                snapshot.get("lease_remaining_sec"),
            ),
            sort_keys=True,
        )
        if not force and sig == self._last_published_sig and (now_mono - self._last_publish_mono) < 2.0:
            return
        connection = http.client.HTTPConnection(self.scope.monitor, self.scope.port, timeout=0.6)
        try:
            connection.request(
                "POST",
                "/api/telemetry/arp-defense",
                json.dumps({"arp_defense": snapshot}),
                {"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            response.read(4096)
            if response.status == 200:
                self._last_published_sig = sig
                self._last_publish_mono = now_mono
        except MONITOR_ERRORS:
            pass
        finally:
            connection.close()

    def network_shield(self, enabled):
        with self._lock:
            if enabled and not self.mac:
                raise RuntimeError("Cần --monitor-mac để đồng bộ cả ARP và lọc SYN")
            previous = self.installed("syn")
            was_pinned = self.pinned
            was_ownership = self.arp_engine.ownership
            try:
                self.change("syn", enabled)
                if self.mac and (enabled or self.pinned):
                    self.binding(enabled, ownership_override="AGENT_MANUAL" if enabled else None)
                self.arp_engine.manual_shield_enabled = enabled
                if not enabled:
                    # Respect explicit L1 OFF (vulnerable demo phase): keep detecting/scoring without silent auto-pin
                    self.arp_engine.policy = DefensePolicy(
                        auto_protect=False,
                        lease_ttl_sec=self.arp_engine.policy.lease_ttl_sec,
                        calm_window_sec=self.arp_engine.policy.calm_window_sec,
                        recovery_window_sec=self.arp_engine.policy.recovery_window_sec,
                        request_ttl_sec=self.arp_engine.policy.request_ttl_sec,
                        unsolicited_burst_threshold=self.arp_engine.policy.unsolicited_burst_threshold,
                        unsolicited_burst_window_sec=self.arp_engine.policy.unsolicited_burst_window_sec,
                    )
                    if self.arp_engine.fsm_state == "PROTECTED":
                        self.arp_engine.fsm_state = "RECOVERY"
                        self.arp_engine.recovery_since = time.monotonic()
            except ERRORS:
                try:
                    if self.pinned != was_pinned:
                        self.binding(was_pinned, ownership_override=was_ownership if was_pinned else None)
                finally:
                    self.change("syn", previous)
                raise
            return {
                "syn_filter": enabled,
                "managed_arp": self.pinned,
                "arp_defense": self.arp_defense_snapshot(),
            }

    def reset(self):
        with self._lock:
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
            self.arp_engine.manual_shield_enabled = False
            self.arp_engine.client_risk = "NONE"
            self.arp_engine.last_conflict_mac = None
            self.arp_engine.last_conflict_reason = ""
            self.arp_engine.lease_expires_mono = None
            self.arp_engine.lease_expires_wall = None
            if hasattr(self.arp_engine, "ewma"):
                self.arp_engine.ewma.reset(time.monotonic())
            self.arp_engine.fsm_state = "VERIFIED" if self.mac_verified else "UNKNOWN"
            if self.lease_store is not None:
                self.lease_store.clear()
            elapsed = time.monotonic() - start
            return {
                "success": not failed and elapsed < 3,
                "failed": failed,
                "duration_ms": round(elapsed * 1000, 2),
                "scope": "target-tv2",
                "authorized_keys": self.key_manager.list_keys(),
                "authorized_keys_backup_active": self.key_manager.backup_active,
            }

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
            return 200, {
                "success": True,
                "status": "ok",
                "scope": "target-tv2",
                "blocked": self.installed("ban"),
                "syn_filter": self.installed("syn"),
                "managed_arp": self.pinned,
                "managed_l2": self.limits.saved is not None or self.ssh_policy.active,
                "ssh_policy_active": self.ssh_policy.active,
                "ssh_policy_mode": self.ssh_policy.mode,
                "authorized_keys_backup_active": self.key_manager.backup_active,
                "arp_mode": self.arp_mode,
                "arp_defense": self.arp_defense_snapshot(),
            }
        if method == "POST" and path == "/api/internal/arp-event":
            if not isinstance(body, dict) or not body.get("src_ip") or not body.get("arp_opcode"):
                return 400, {"success": False}
            action, snap = self.ingest_arp_event(body)
            return 200, {"success": True, "action": action.kind, "arp_defense": snap}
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
        remote = self.client_address[0]
        is_monitor = remote == firewall.scope.monitor
        is_local_internal = (
            remote in ("127.0.0.1", firewall.scope.target)
            and self.command == "POST"
            and self.path == "/api/internal/arp-event"
        )
        if (is_monitor or is_local_internal) and "Origin" not in self.headers:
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
        return client_address[0] in (self.firewall.scope.monitor, "127.0.0.1", self.firewall.scope.target)


def main():
    parser = arguments(__doc__)
    parser.add_argument("--syn-filter", action="store_true")
    parser.add_argument("--monitor-mac", type=str.lower, help="Ghim ARP Máy 3 nếu MAC động đã khớp")
    parser.add_argument("--ssh-user", type=str, default=None, help="User Linux sở hữu authorized_keys cần bảo vệ")
    parser.add_argument("--no-ssh-audit", action="store_true", help="Tắt luồng đọc log SSH Fingerprint/command nền")
    parser.add_argument("--arp-mode", choices=("v1", "v2", "v3"), default="v3",
                        help="Phiên bản thuật toán phòng thủ ARP (mặc định: v3)")
    parser.add_argument("--lease-ttl", type=float, default=60.0,
                        help="Thời hạn TTL lease tự bảo vệ (giây, mặc định: 60)")
    parser.add_argument("--auto-protect", action="store_true",
                        help="Tự động ghim TTL lease ngay trên M1 khi FSM vào CONFLICT (mặc định tắt để giữ nguyên pha Khiên L1 TẮT)")
    parser.add_argument("--state-file", type=str, default=None,
                        help="Đường dẫn file lease bền vững cho crash recovery")
    args = parser.parse_args()
    scope = from_args(args)
    scope.check_monitor()
    state_path = args.state_file or str(LeaseStore._default_path())
    firewall = Firewall(
        scope,
        scope.interface(),
        args.monitor_mac,
        ssh_user=args.ssh_user,
        arp_mode=args.arp_mode,
        lease_ttl_sec=args.lease_ttl,
        auto_protect=args.auto_protect,
        state_file=state_path,
    )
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
            firewall.reconcile_startup()
            firewall.change("syn", args.syn_filter)
            if args.monitor_mac:
                firewall.binding(True, ownership_override="AGENT_MANUAL")
            if ssh_audit:
                ssh_audit.start()
            firewall.publish_arp_defense(firewall.arp_defense_snapshot(), force=True)
            print(
                f"TV2 Defense Agent ({args.arp_mode.upper()}) · {scope.target}:18080 · Monitor {scope.monitor} · "
                f"SSH Guard + Audit ON · Keys {firewall.key_manager.path}",
                flush=True,
            )
            while not stop.is_set():
                server.handle_request()
                snap = firewall.tick()
                if snap is not None:
                    firewall.publish_arp_defense(snap)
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
