"""Real-time OpenSSH Audit & Command Telemetry Agent for Machine 1 (Target).
Streams SSH authentication (including Key Fingerprint SHA256), SFTP file accesses,
and executed child commands from /proc directly to God-View SIEM (/api/telemetry/ssh),
isolated off-host so an attacker cannot erase logs on Target."""
import argparse
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import uuid

# OpenSSH log patterns (systemd journald & /var/log/auth.log)
RE_ACCEPTED_KEY = re.compile(
    r"sshd(?:-\w+)?\[(?P<pid>\d+)\]:\s+Accepted\s+(?P<method>publickey)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port\s+(?P<port>\d+)\s+ssh2:\s+(?P<key_type>\S+)\s+(?P<fp>SHA256:\S+)"
)
RE_ACCEPTED_GENERIC = re.compile(
    r"sshd(?:-\w+)?\[(?P<pid>\d+)\]:\s+Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port\s+(?P<port>\d+)"
)
RE_FAILED_AUTH = re.compile(
    r"sshd(?:-\w+)?\[(?P<pid>\d+)\]:\s+(?:Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)"
    r"|User\s+(?P<denied_user>\S+)\s+from\s+(?P<denied_ip>\d+\.\d+\.\d+\.\d+)\s+not allowed)"
    r"(?:\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)(?:\s+port\s+(?P<port>\d+))?)?"
)
RE_DISCONNECTED = re.compile(
    r"sshd(?:-\w+)?\[(?P<pid>\d+)\]:\s+(?:Disconnected from user|Connection closed by user)\s+"
    r"(?P<user>\S+)\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port\s+(?P<port>\d+)"
)
RE_PAM_SESSION_CLOSED = re.compile(
    r"sshd(?:-\w+)?\[(?P<pid>\d+)\]:\s+pam_unix\(sshd:session\):\s+session closed for user\s+(?P<user>\S+)"
)
RE_SFTP_OPEN = re.compile(
    r"(?:internal-sftp|sftp-server)\[(?P<pid>\d+)\]:\s+open\s+\"(?P<path>[^\"]+)\"\s+flags\s+(?P<flags>\S+)"
)
RE_SFTP_SESSION = re.compile(
    r"(?:internal-sftp|sftp-server)\[(?P<pid>\d+)\]:\s+session opened for local user\s+(?P<user>\S+)\s+from\s+\[(?P<ip>\d+\.\d+\.\d+\.\d+)\]"
)
RE_CLIENT_BANNER = re.compile(
    r"sshd(?:-\w+)?\[(?P<pid>\d+)\]:\s+.*remote software version\s+(?P<banner>\S+)"
)


def parse_sshd_log_line(line, *, now_iso=None, session_ctx=None):
    """Parse a single OpenSSH/internal-sftp log line into a normalized SshAuditEvent dict or None."""
    if not line or not isinstance(line, str):
        return None
    ts = now_iso or datetime.now(timezone.utc).isoformat()
    ctx = session_ctx if session_ctx is not None else {}

    m = RE_ACCEPTED_KEY.search(line)
    if m:
        pid = int(m.group("pid"))
        ev = {
            "schema_version": "2.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": ts,
            "event_type": "AUTH_ACCEPTED",
            "src_ip": m.group("ip"),
            "src_port": int(m.group("port")),
            "user": m.group("user"),
            "key_type": m.group("key_type"),
            "fingerprint": m.group("fp"),
            "pid": pid,
            "session_id": f"sshd-{pid}-{m.group('ip')}",
            "raw_line": line.strip()[:300],
        }
        ctx[pid] = {"user": ev["user"], "src_ip": ev["src_ip"], "fingerprint": ev["fingerprint"], "session_id": ev["session_id"]}
        ctx["__last__"] = ctx[pid]
        return ev

    m = RE_ACCEPTED_GENERIC.search(line)
    if m:
        pid = int(m.group("pid"))
        ev = {
            "schema_version": "2.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": ts,
            "event_type": "AUTH_ACCEPTED",
            "src_ip": m.group("ip"),
            "src_port": int(m.group("port")),
            "user": m.group("user"),
            "key_type": m.group("method"),
            "fingerprint": None,
            "pid": pid,
            "session_id": f"sshd-{pid}-{m.group('ip')}",
            "raw_line": line.strip()[:300],
        }
        ctx[pid] = {"user": ev["user"], "src_ip": ev["src_ip"], "fingerprint": None, "session_id": ev["session_id"]}
        ctx["__last__"] = ctx[pid]
        return ev

    m = RE_FAILED_AUTH.search(line)
    if m:
        pid = int(m.group("pid"))
        ip = m.group("ip") or m.group("denied_ip") or "0.0.0.0"
        user = m.group("user") or m.group("denied_user") or "unknown"
        return {
            "schema_version": "2.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": ts,
            "event_type": "AUTH_FAILED",
            "src_ip": ip,
            "src_port": int(m.group("port")) if m.group("port") else None,
            "user": user,
            "key_type": m.group("method") or "denied",
            "pid": pid,
            "session_id": f"sshd-{pid}-{ip}",
            "raw_line": line.strip()[:300],
        }

    m = RE_SFTP_SESSION.search(line)
    if m:
        pid = int(m.group("pid"))
        info = {"user": m.group("user"), "src_ip": m.group("ip"), "fingerprint": None, "session_id": f"sshd-{pid}-{m.group('ip')}"}
        if "__last__" in ctx and ctx["__last__"].get("src_ip") == m.group("ip"):
            info["fingerprint"] = ctx["__last__"].get("fingerprint")
            info["session_id"] = ctx["__last__"].get("session_id")
        ctx[pid] = info
        return {
            "schema_version": "2.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": ts,
            "event_type": "SESSION_OPENED",
            "src_ip": info["src_ip"],
            "user": info["user"],
            "fingerprint": info["fingerprint"],
            "pid": pid,
            "session_id": info["session_id"],
            "command": "subsystem sftp (internal-sftp)",
            "raw_line": line.strip()[:300],
        }

    m = RE_SFTP_OPEN.search(line)
    if m:
        pid = int(m.group("pid"))
        info = ctx.get(pid) or ctx.get("__last__") or {"user": "unknown", "src_ip": "0.0.0.0", "fingerprint": None, "session_id": f"sftp-{pid}"}
        return {
            "schema_version": "2.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": ts,
            "event_type": "SFTP_ACCESS",
            "src_ip": info["src_ip"],
            "user": info["user"],
            "fingerprint": info.get("fingerprint"),
            "pid": pid,
            "session_id": info["session_id"],
            "command": f"sftp open ({m.group('flags')}) {m.group('path')}",
            "file_path": m.group("path"),
            "raw_line": line.strip()[:300],
        }

    m = RE_CLIENT_BANNER.search(line)
    if m:
        pid = int(m.group("pid"))
        info = ctx.get(pid) or ctx.get("__last__")
        if info:
            return {
                "schema_version": "2.0",
                "event_id": str(uuid.uuid4()),
                "timestamp": ts,
                "event_type": "CLIENT_BANNER",
                "src_ip": info["src_ip"],
                "user": info["user"],
                "fingerprint": info.get("fingerprint"),
                "client_banner": m.group("banner"),
                "pid": pid,
                "session_id": info["session_id"],
                "raw_line": line.strip()[:300],
            }

    m = RE_DISCONNECTED.search(line)
    if m:
        pid = int(m.group("pid"))
        info = ctx.pop(pid, None)
        return {
            "schema_version": "2.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": ts,
            "event_type": "SESSION_CLOSED",
            "src_ip": m.group("ip"),
            "src_port": int(m.group("port")),
            "user": m.group("user"),
            "fingerprint": info.get("fingerprint") if info else None,
            "pid": pid,
            "session_id": info["session_id"] if info else f"sshd-{pid}-{m.group('ip')}",
            "raw_line": line.strip()[:300],
        }

    m = RE_PAM_SESSION_CLOSED.search(line)
    if m:
        pid = int(m.group("pid"))
        info = ctx.pop(pid, None)
        if info:
            return {
                "schema_version": "2.0",
                "event_id": str(uuid.uuid4()),
                "timestamp": ts,
                "event_type": "SESSION_CLOSED",
                "src_ip": info["src_ip"],
                "user": m.group("user"),
                "fingerprint": info.get("fingerprint"),
                "pid": pid,
                "session_id": info["session_id"],
                "raw_line": line.strip()[:300],
            }

    return None


def scan_ssh_child_commands(proc=Path("/proc"), seen_pids=None, session_ctx=None, now_iso=None):
    """Inspect /proc for newly spawned child processes under sshd/sshd-* sessions
    to capture executed commands (e.g. `python3 -u -`, `sh -c ...`) even without auditd."""
    seen = seen_pids if seen_pids is not None else set()
    ctx = session_ctx if session_ctx is not None else {}
    ts = now_iso or datetime.now(timezone.utc).isoformat()

    procs = {}
    for entry in proc.glob("[0-9]*"):
        try:
            pid = int(entry.name)
            status = dict(
                line.split(":", 1)
                for line in (entry / "status").read_text(errors="replace").splitlines()
                if ":" in line
            )
            name = status.get("Name", "").strip()
            ppid = int(status.get("PPid", "0").strip())
            cmdline_raw = (entry / "cmdline").read_bytes()
            argv = [part.decode(errors="replace") for part in cmdline_raw.split(b"\0") if part]
            procs[pid] = {"name": name, "ppid": ppid, "cmd": " ".join(argv)[:240] if argv else name}
        except (OSError, ValueError):
            continue

    # Prune exited PIDs from seen set
    for old_pid in list(seen):
        if old_pid not in procs:
            seen.discard(old_pid)

    events = []
    for pid, info in procs.items():
        if pid in seen:
            continue
        parent = procs.get(info["ppid"])
        if not parent:
            continue
        parent_is_sshd = parent["name"] == "sshd" or parent["name"].startswith("sshd-")
        self_is_sshd = info["name"] == "sshd" or info["name"].startswith("sshd-")
        if not parent_is_sshd or self_is_sshd:
            continue
        seen.add(pid)
        # Skip OS PAM MOTD helper noise on Ubuntu logins
        if "update-motd.d" in info["cmd"] or "motd.dynamic" in info["cmd"]:
            continue
        # Match strictly by ancestry (handles sshd [priv] -> sshd-session -> child)
        # so processes from unrelated admin SSH sessions never bleed into S1.
        session = None
        cur_pid = info["ppid"]
        for _ in range(4):
            if cur_pid in ctx:
                session = ctx[cur_pid]
                break
            cur_proc = procs.get(cur_pid)
            if not cur_proc or cur_proc["ppid"] <= 1 or cur_proc["ppid"] == cur_pid:
                break
            cur_pid = cur_proc["ppid"]
        if not session:
            continue
        events.append({
            "schema_version": "2.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": ts,
            "event_type": "COMMAND_EXEC",
            "src_ip": session["src_ip"],
            "user": session["user"],
            "fingerprint": session.get("fingerprint"),
            "pid": pid,
            "session_id": session["session_id"],
            "command": info["cmd"],
        })
    return events


def publish_ssh_events(host, port, events, timeout=1.5):
    if not events:
        return
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(
            "POST",
            "/api/telemetry/ssh",
            json.dumps({"events": events}),
            {"Content-Type": "application/json"},
        )
        res = conn.getresponse()
        res.read(4096)
        if res.status != 200:
            raise RuntimeError(f"/api/telemetry/ssh HTTP {res.status}")
    finally:
        conn.close()


class SshAuditStreamer:
    """Background streamer usable standalone or embedded inside lan_defense.py."""

    def __init__(self, godview_ip, godview_port, stop_event):
        self.godview_ip = str(godview_ip)
        self.godview_port = int(godview_port)
        self.stop_event = stop_event
        self.session_ctx = {}
        # Pre-seed existing PIDs so processes started before the agent are never misattributed
        self.seen_pids = {
            int(p.name) for p in Path("/proc").glob("[0-9]*") if p.name.isdigit()
        }
        self._queue = queue.Queue(maxsize=256)
        self._threads = []
        self._journal_proc = None

    def _tail_journal(self):
        cmd = ["journalctl", "-u", "ssh", "-u", "sshd", "-f", "-n", "0", "-o", "short-iso"]
        try:
            self._journal_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            assert self._journal_proc.stdout is not None
            for line in self._journal_proc.stdout:
                if self.stop_event.is_set():
                    break
                ev = parse_sshd_log_line(line, session_ctx=self.session_ctx)
                if ev:
                    try:
                        self._queue.put_nowait(ev)
                    except queue.Full:
                        pass
        except OSError:
            # Fallback: tail /var/log/auth.log if journalctl is unavailable
            auth_log = Path("/var/log/auth.log")
            if auth_log.is_file():
                try:
                    with auth_log.open("r", errors="replace") as handle:
                        handle.seek(0, os.SEEK_END)
                        while not self.stop_event.is_set():
                            line = handle.readline()
                            if not line:
                                self.stop_event.wait(0.25)
                                continue
                            ev = parse_sshd_log_line(line, session_ctx=self.session_ctx)
                            if ev:
                                try:
                                    self._queue.put_nowait(ev)
                                except queue.Full:
                                    pass
                except OSError:
                    pass
        finally:
            if self._journal_proc and self._journal_proc.poll() is None:
                self._journal_proc.terminate()

    def _flush_loop(self):
        while not self.stop_event.is_set():
            batch = []
            try:
                while len(batch) < 40:
                    batch.append(self._queue.get_nowait())
            except queue.Empty:
                pass
            if self.session_ctx:
                try:
                    cmd_events = scan_ssh_child_commands(
                        seen_pids=self.seen_pids,
                        session_ctx=self.session_ctx,
                    )
                    batch.extend(cmd_events)
                except OSError:
                    pass
            if batch:
                try:
                    publish_ssh_events(self.godview_ip, self.godview_port, batch)
                except Exception:
                    pass
            self.stop_event.wait(0.35)

    def start(self):
        t_log = threading.Thread(target=self._tail_journal, name="pbl4-ssh-journal", daemon=True)
        t_flush = threading.Thread(target=self._flush_loop, name="pbl4-ssh-flush", daemon=True)
        self._threads = [t_log, t_flush]
        t_log.start()
        t_flush.start()

    def stop(self):
        if self._journal_proc and self._journal_proc.poll() is None:
            try:
                self._journal_proc.terminate()
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--godview-ip", default=os.getenv("GODVIEW_IP"), type=ipaddress.IPv4Address,
                        required=not os.getenv("GODVIEW_IP"))
    parser.add_argument("--godview-port", type=int, default=int(os.getenv("GODVIEW_PORT", "4000")))
    args = parser.parse_args()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    streamer = SshAuditStreamer(str(args.godview_ip), args.godview_port, stop)
    streamer.start()
    print(f"SSH Audit Agent -> http://{args.godview_ip}:{args.godview_port}/api/telemetry/ssh", flush=True)
    try:
        while not stop.wait(0.5):
            pass
    finally:
        streamer.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
