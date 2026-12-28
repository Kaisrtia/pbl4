"""Real L2 SSH Access Control, Authorized Keys Lifecycle (auto-backup/restore),
Active SSH Session Killer, and 4-Point Backdoor Scanner for Linux Target."""
import base64
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import struct
import subprocess
import tempfile

ALLOWED_PUBKEY_TYPES = frozenset({
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
})

DEFAULT_DROPIN_PATH = Path("/etc/ssh/sshd_config.d/99-pbl4-l2.conf")
DEFAULT_SSHD_CONFIG = Path("/etc/ssh/sshd_config")
STANDARD_LAB_PORTS = frozenset({22, 8000, 18000, 18080})
DEMO_BACKDOOR_MARKERS = ("pbl4-demo-backdoor-key",)


def _strip_demo_backdoor_lines(raw_bytes):
    """Remove any leftover lab demo backdoor keys so baseline/restore is always clean."""
    text = raw_bytes.decode("utf-8", errors="replace")
    kept = [
        line for line in text.splitlines(keepends=True)
        if not any(marker in line for marker in DEMO_BACKDOOR_MARKERS)
    ]
    return "".join(kept).encode("utf-8")


def run_sys(*args, check=True, timeout=2.0):
    return subprocess.run(
        args,
        check=check,
        text=True,
        capture_output=True,
        timeout=timeout,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
    )


def parse_public_key_line(line):
    """Parse one OpenSSH authorized_keys line and return dict with SHA256 fingerprint, or None."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    parts = stripped.split()
    type_idx = None
    for idx, token in enumerate(parts):
        if token in ALLOWED_PUBKEY_TYPES:
            type_idx = idx
            break
    if type_idx is None or type_idx + 1 >= len(parts):
        return None
    key_type = parts[type_idx]
    blob_b64 = parts[type_idx + 1]
    comment = " ".join(parts[type_idx + 2:]) if type_idx + 2 < len(parts) else ""
    try:
        blob = base64.b64decode(blob_b64.encode("ascii"), validate=True)
    except Exception:
        return None
    if len(blob) < 32:
        return None
    digest = hashlib.sha256(blob).digest()
    fingerprint = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
    return {
        "fingerprint": fingerprint,
        "key_type": key_type,
        "comment": comment,
        "normalized": f"{key_type} {blob_b64}" + (f" {comment}" if comment else ""),
    }


def validate_new_public_key(raw):
    """Validate an Admin-supplied OpenSSH Public Key. Explicitly rejects Private Keys."""
    if not isinstance(raw, str):
        raise ValueError("Public key phải là chuỗi văn bản")
    text = raw.strip()
    if not text:
        raise ValueError("Public key không được để trống")
    upper = text.upper()
    if "PRIVATE KEY" in upper or "BEGIN OPENSSH" in upper or "BEGIN RSA" in upper or "BEGIN EC" in upper:
        raise ValueError("Từ chối! Tuyệt đối KHÔNG nhập Private Key lên SIEM — chỉ nạp Public Key (.pub)")
    if "\n" in text or "\r" in text or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError("Public key phải là đúng 1 dòng hợp lệ, không chứa ký tự điều khiển")
    if len(text) > 4096:
        raise ValueError("Public key vượt quá độ dài cho phép")
    parsed = parse_public_key_line(text)
    if not parsed:
        raise ValueError("Định dạng OpenSSH Public Key không hợp lệ (cần ssh-ed25519 / ssh-rsa / ecdsa-...)")
    return parsed


def resolve_ssh_user(explicit_user=None):
    """Resolve the Target Linux SSH user whose authorized_keys should be managed."""
    for candidate in (
        explicit_user,
        os.environ.get("LAB_SSH_USER"),
        os.environ.get("SUDO_USER"),
    ):
        if candidate and candidate.strip() and candidate.strip() != "root":
            try:
                return pwd.getpwnam(candidate.strip())
            except KeyError:
                continue
    # Fallback: owner of this repository
    try:
        repo_uid = Path(__file__).resolve().parents[1].stat().st_uid
        if repo_uid != 0:
            return pwd.getpwuid(repo_uid)
    except (OSError, KeyError):
        pass
    try:
        return pwd.getpwnam("lab")
    except KeyError:
        return pwd.getpwuid(os.getuid())


class AuthorizedKeysManager:
    """Manage Target user's ~/.ssh/authorized_keys with guaranteed startup snapshot & 100% restore."""

    def __init__(self, ssh_user=None, authorized_keys_path=None):
        if authorized_keys_path is not None:
            self.path = Path(authorized_keys_path)
            self.uid = os.getuid()
            self.gid = os.getgid()
            self.username = ssh_user or pwd.getpwuid(self.uid).pw_name
        else:
            pw = resolve_ssh_user(ssh_user)
            self.username = pw.pw_name
            self.uid = pw.pw_uid
            self.gid = pw.pw_gid
            self.path = Path(pw.pw_dir) / ".ssh" / "authorized_keys"
        self._original_existed = False
        self._original_bytes = b""
        self._original_mode = 0o600
        self._capture_startup_snapshot()

    def _capture_startup_snapshot(self):
        """Capture clean baseline at agent startup so even out-of-band SSH edits
        (like an attacker planting a backdoor key) are 100% reverted on RESET LAB / Ctrl+C.
        Any leftover demo backdoor markers are excluded from the clean baseline."""
        if self.path.exists():
            st = self.path.stat()
            self._original_existed = True
            self._original_bytes = _strip_demo_backdoor_lines(self.path.read_bytes())
            self._original_mode = st.st_mode & 0o777
            self.uid = st.st_uid
            self.gid = st.st_gid
        else:
            self._original_existed = False
            self._original_bytes = b""
            self._original_mode = 0o600

    @property
    def backup_active(self):
        try:
            if not self._original_existed:
                return self.path.exists()
            if not self.path.exists():
                return True
            return self.path.read_bytes() != self._original_bytes
        except OSError:
            return False

    def _write_atomic(self, content_bytes, mode=0o600):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
            if os.geteuid() == 0:
                os.chown(self.path.parent, self.uid, self.gid)
        except OSError:
            pass
        fd, tmp_name = tempfile.mkstemp(dir=str(self.path.parent), prefix=".pbl4-authkeys-")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_path, mode)
            if os.geteuid() == 0:
                try:
                    os.chown(tmp_path, self.uid, self.gid)
                except OSError:
                    pass
            tmp_path.replace(self.path)
        finally:
            tmp_path.unlink(missing_ok=True)

    def list_keys(self):
        if not self.path.is_file():
            return []
        keys = []
        for idx, line in enumerate(self.path.read_text(errors="replace").splitlines()):
            parsed = parse_public_key_line(line)
            if parsed:
                keys.append({
                    "fingerprint": parsed["fingerprint"],
                    "key_type": parsed["key_type"],
                    "comment": parsed["comment"],
                    "index": idx,
                })
        return keys

    def revoke_by_fingerprint(self, fingerprint):
        if not isinstance(fingerprint, str) or not fingerprint.startswith("SHA256:"):
            raise ValueError("Fingerprint không hợp lệ (cần định dạng SHA256:...)")
        if not self.path.is_file():
            return {"revoked_count": 0, "authorized_keys": [], "backup_active": self.backup_active}
        lines = self.path.read_text(errors="replace").splitlines(keepends=True)
        kept = []
        revoked = 0
        for line in lines:
            parsed = parse_public_key_line(line)
            if parsed and parsed["fingerprint"] == fingerprint:
                revoked += 1
            else:
                kept.append(line)
        if revoked > 0:
            self._write_atomic("".join(kept).encode("utf-8"), mode=self._original_mode or 0o600)
        return {
            "revoked_count": revoked,
            "fingerprint": fingerprint,
            "authorized_keys": self.list_keys(),
            "backup_active": self.backup_active,
        }

    def add_public_key(self, raw_public_key):
        parsed = validate_new_public_key(raw_public_key)
        existing = self.list_keys()
        if any(k["fingerprint"] == parsed["fingerprint"] for k in existing):
            return {
                "added": False,
                "duplicate": True,
                "key": {k: parsed[k] for k in ("fingerprint", "key_type", "comment")},
                "authorized_keys": existing,
                "backup_active": self.backup_active,
            }
        current = self.path.read_text(errors="replace") if self.path.is_file() else ""
        if current and not current.endswith("\n"):
            current += "\n"
        updated = current + parsed["normalized"] + "\n"
        self._write_atomic(updated.encode("utf-8"), mode=self._original_mode or 0o600)
        return {
            "added": True,
            "duplicate": False,
            "key": {k: parsed[k] for k in ("fingerprint", "key_type", "comment")},
            "authorized_keys": self.list_keys(),
            "backup_active": self.backup_active,
        }

    def restore(self):
        if not self.backup_active:
            return {"restored": False, "backup_active": False, "authorized_keys": self.list_keys()}
        if self._original_existed:
            self._write_atomic(self._original_bytes, mode=self._original_mode or 0o600)
        else:
            self.path.unlink(missing_ok=True)
        return {"restored": True, "backup_active": False, "authorized_keys": self.list_keys()}


def _ipv4_to_proc_hex(ip_str):
    packed = socket.inet_aton(ip_str)
    # /proc/net/tcp stores little-endian 32-bit hex on x86/ARM little-endian Linux
    return f"{struct.unpack('<I', packed)[0]:08X}"


def find_peer_ssh_pids(peer_ip, proc=Path("/proc")):
    """Find active child sshd session PIDs connected to peer_ip (never returns main sshd listener)."""
    pids = set()
    # 1. Preferred: ss -tnp '( sport = :22 )'
    try:
        out = run_sys("ss", "-tnp", "sport", "=", ":22", check=False, timeout=1.0).stdout
        for line in out.splitlines():
            if peer_ip not in line or "ESTAB" not in line:
                continue
            for match in re.finditer(r"pid=(\d+)", line):
                pids.add(int(match.group(1)))
    except Exception:
        pass

    # 2. Validate against /proc so we NEVER kill the main listener (PPid == 1) or non-sshd PIDs
    main_pid = None
    for pidfile in (Path("/run/sshd.pid"), Path("/var/run/sshd.pid")):
        try:
            if pidfile.is_file():
                main_pid = int(pidfile.read_text().strip())
                break
        except (OSError, ValueError):
            continue

    safe_targets = []
    for pid in sorted(pids):
        if pid <= 1 or pid == main_pid:
            continue
        try:
            status_lines = (proc / str(pid) / "status").read_text(errors="replace").splitlines()
            fields = dict(line.split(":", 1) for line in status_lines if ":" in line)
            name = fields.get("Name", "").strip()
            ppid = int(fields.get("PPid", "0").strip())
            if ppid <= 1:
                continue
            if name == "sshd" or name.startswith("sshd-") or name == "sftp-server":
                safe_targets.append(pid)
        except (OSError, ValueError):
            continue

    # 3. Also include direct child processes (python3 / sh / sftp-server) of those sshd sessions
    session_set = set(safe_targets)
    if session_set:
        for d in proc.glob("[0-9]*"):
            try:
                pid = int(d.name)
                if pid in session_set:
                    continue
                status_lines = (d / "status").read_text(errors="replace").splitlines()
                fields = dict(line.split(":", 1) for line in status_lines if ":" in line)
                if int(fields.get("PPid", "0").strip()) in session_set:
                    safe_targets.append(pid)
            except (OSError, ValueError):
                continue
    return sorted(set(safe_targets))


class SshPolicyManager:
    """Real L2 SSH Access Control via /etc/ssh/sshd_config.d/99-pbl4-l2.conf + active session kill,
    with automatic iptables :22 fallback if sshd_config.d is not supported on the host."""

    def __init__(self, scope, iface, dropin_path=DEFAULT_DROPIN_PATH, sshd_config=DEFAULT_SSHD_CONFIG):
        self.scope = scope
        self.iface = iface
        self.dropin_path = Path(dropin_path)
        self.sshd_config = Path(sshd_config)
        self.active = False
        self.mode = None  # "sshd_dropin" | "iptables_fallback" | None
        self._fallback_rule = (
            "-i", iface, "-s", scope.peer, "-d", scope.target, "-p", "tcp",
            "--dport", "22", "-m", "comment", "--comment", "pbl4-tv2-l2-ssh", "-j", "DROP",
        )

    def _supports_dropin(self):
        if not self.dropin_path.parent.is_dir() or not self.sshd_config.is_file():
            return False
        try:
            text = self.sshd_config.read_text(errors="replace")
            return bool(re.search(r"^\s*Include\s+.*sshd_config\.d", text, re.MULTILINE))
        except OSError:
            return False

    def _reload_sshd(self):
        # Validate config syntax before reloading so we can never break sshd
        check = run_sys("sshd", "-t", check=False, timeout=2.0)
        if check.returncode != 0:
            raise RuntimeError(f"sshd -t thất bại: {(check.stderr or '').strip()}")
        for svc in ("sshd", "ssh"):
            res = run_sys("systemctl", "reload", svc, check=False, timeout=2.0)
            if res.returncode == 0:
                return svc
        for pidfile in (Path("/run/sshd.pid"), Path("/var/run/sshd.pid")):
            if pidfile.is_file():
                pid = int(pidfile.read_text().strip())
                os.kill(pid, signal.SIGHUP)
                return f"sighup:{pid}"
        raise RuntimeError("Không tìm thấy dịch vụ sshd/ssh để reload")

    def _fallback_installed(self):
        res = run_sys("iptables", "-C", "INPUT", *self._fallback_rule, check=False, timeout=1.0)
        stderr_lower = (res.stderr or "").lower()
        if res.returncode == 1 and any(
            tok in stderr_lower
            for tok in ("bad rule", "does a matching rule exist", "no such file or directory", "no chain/target/match")
        ):
            return False
        res.check_returncode()
        return True

    def _set_fallback_iptables(self, enabled):
        if enabled:
            if not self._fallback_installed():
                run_sys("iptables", "-I", "INPUT", *self._fallback_rule, timeout=1.0)
        else:
            attempts = 0
            while self._fallback_installed() and attempts < 5:
                run_sys("iptables", "-D", "INPUT", *self._fallback_rule, timeout=1.0)
                attempts += 1

    def kill_active_sessions(self):
        pids = find_peer_ssh_pids(self.scope.peer)
        killed = []
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
                killed.append(pid)
            except OSError:
                continue
        return killed

    def apply(self, enabled):
        if enabled:
            killed = self.kill_active_sessions()
            if self._supports_dropin():
                policy_text = (
                    "# Managed by PBL4 L2 SSH Access Control (auto-removed on disable/reset)\n"
                    f"Match Address {self.scope.peer}\n"
                    "    DenyUsers *\n"
                    "    PubkeyAuthentication no\n"
                    "    PasswordAuthentication no\n"
                )
                try:
                    self.dropin_path.write_text(policy_text, encoding="utf-8")
                    os.chmod(self.dropin_path, 0o644)
                    reloaded = self._reload_sshd()
                    self.active = True
                    self.mode = "sshd_dropin"
                    return {
                        "ssh_policy_active": True,
                        "ssh_policy_mode": self.mode,
                        "sshd_reloaded": reloaded,
                        "killed_pids": killed,
                    }
                except Exception:
                    self.dropin_path.unlink(missing_ok=True)
            # Safe fallback: scoped iptables DROP on port 22 so L2 ALWAYS blocks SSH for real
            self._set_fallback_iptables(True)
            self.active = True
            self.mode = "iptables_fallback"
            return {
                "ssh_policy_active": True,
                "ssh_policy_mode": self.mode,
                "killed_pids": killed,
            }

        # Disable / restore
        removed_dropin = False
        if self.dropin_path.exists():
            self.dropin_path.unlink(missing_ok=True)
            removed_dropin = True
            try:
                self._reload_sshd()
            except Exception:
                pass
        if self.mode == "iptables_fallback":
            try:
                self._set_fallback_iptables(False)
            except Exception:
                pass
        elif os.geteuid() == 0:
            try:
                if self._fallback_installed():
                    self._set_fallback_iptables(False)
            except Exception:
                pass
        self.active = False
        self.mode = None
        return {"ssh_policy_active": False, "ssh_policy_mode": None, "removed_dropin": removed_dropin}


class BackdoorScanner:
    """4-point Linux persistence/backdoor scanner compared against clean startup baseline."""

    def __init__(self, key_manager, extra_paths=None):
        self.key_manager = key_manager
        paths = extra_paths or {}
        self.passwd_path = Path(paths.get("passwd", "/etc/passwd"))
        self.sudoers_dir = Path(paths.get("sudoers_d", "/etc/sudoers.d"))
        self.cron_dir = Path(paths.get("cron_d", "/etc/cron.d"))
        self.systemd_dir = Path(paths.get("systemd_system", "/etc/systemd/system"))
        self.baseline = self._capture_snapshot()

    def _read_scheduled_tasks(self):
        items = set()
        for folder in (self.cron_dir, self.systemd_dir):
            if folder.is_dir():
                try:
                    for entry in sorted(folder.iterdir()):
                        if entry.is_file() and not entry.name.startswith("."):
                            try:
                                digest = hashlib.sha256(entry.read_bytes()).hexdigest()[:12]
                            except OSError:
                                digest = "unreadable"
                            items.add(f"{entry}:{digest}")
                except OSError:
                    pass
        try:
            res = run_sys("crontab", "-u", self.key_manager.username, "-l", check=False, timeout=1.0)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    clean = line.strip()
                    if clean and not clean.startswith("#"):
                        items.add(f"crontab:{self.key_manager.username}:{clean}")
        except Exception:
            pass
        return items

    def _read_users_and_sudoers(self):
        users = set()
        uid0_non_root = []
        if self.passwd_path.is_file():
            for line in self.passwd_path.read_text(errors="replace").splitlines():
                parts = line.split(":")
                if len(parts) >= 7:
                    name, uid_s, shell = parts[0], parts[2], parts[6]
                    if uid_s == "0" and name != "root":
                        uid0_non_root.append(name)
                    if not shell.endswith(("nologin", "false", "sync")):
                        users.add(f"user:{name}:{uid_s}:{shell}")
        if self.sudoers_dir.is_dir():
            try:
                for entry in sorted(self.sudoers_dir.iterdir()):
                    if entry.is_file() and not entry.name.startswith("."):
                        users.add(f"sudoers:{entry.name}")
            except OSError:
                pass
        return users, uid0_non_root

    def _read_listening_ports(self):
        ports = set()
        try:
            out = run_sys("ss", "-tln", check=False, timeout=1.0).stdout
            for line in out.splitlines()[1:]:
                cols = line.split()
                if len(cols) >= 4:
                    local = cols[3]
                    if ":" in local:
                        port_str = local.rsplit(":", 1)[-1]
                        if port_str.isdigit():
                            ports.add(int(port_str))
        except Exception:
            pass
        return ports

    def _capture_snapshot(self):
        keys = {
            k["fingerprint"]
            for k in self.key_manager.list_keys()
            if not any(marker in (k.get("comment") or "") for marker in DEMO_BACKDOOR_MARKERS)
        }
        tasks = self._read_scheduled_tasks()
        users, _ = self._read_users_and_sudoers()
        ports = self._read_listening_ports()
        return {"keys": keys, "tasks": tasks, "users": users, "ports": ports}

    def refresh_baseline(self):
        self.baseline = self._capture_snapshot()

    def scan(self):
        now = datetime.now(timezone.utc).isoformat()
        findings = []

        # 1. authorized_keys
        cur_keys_list = self.key_manager.list_keys()
        cur_keys = {k["fingerprint"] for k in cur_keys_list}
        added_keys = sorted(cur_keys - self.baseline["keys"])
        for fp in added_keys:
            findings.append({
                "category": "authorized_keys",
                "severity": "CRITICAL",
                "summary": "Phát hiện SSH Public Key lạ được chèn thêm vào authorized_keys",
                "detail": f"Fingerprint mới: {fp} ({self.key_manager.path})",
                "fingerprint": fp,
            })

        # 2. Scheduled tasks (cron / systemd)
        cur_tasks = self._read_scheduled_tasks()
        added_tasks = sorted(cur_tasks - self.baseline["tasks"])
        for item in added_tasks:
            findings.append({
                "category": "scheduled_tasks",
                "severity": "HIGH",
                "summary": "Phát hiện cronjob hoặc systemd service mới/bị sửa đổi",
                "detail": item,
            })

        # 3. Users & sudoers
        cur_users, uid0_non_root = self._read_users_and_sudoers()
        added_users = sorted(cur_users - self.baseline["users"])
        for name in uid0_non_root:
            findings.append({
                "category": "users_and_sudoers",
                "severity": "CRITICAL",
                "summary": f"Phát hiện tài khoản không phải root có UID=0: {name}",
                "detail": f"/etc/passwd chứa user đặc quyền root ẩn: {name}",
            })
        for item in added_users:
            findings.append({
                "category": "users_and_sudoers",
                "severity": "HIGH",
                "summary": "Phát hiện thay đổi tài khoản shell hoặc file sudoers.d",
                "detail": item,
            })

        # 4. Listening ports
        cur_ports = self._read_listening_ports()
        added_ports = sorted((cur_ports - self.baseline["ports"]) - STANDARD_LAB_PORTS)
        for port in added_ports:
            findings.append({
                "category": "listening_ports",
                "severity": "HIGH",
                "summary": f"Phát hiện cổng TCP lắng nghe bất thường mới mở: :{port}",
                "detail": f"Cổng :{port} không có trong baseline khi khởi động (nghi vấn bind shell / backdoor)",
            })

        checks = {
            "authorized_keys": {
                "status": "SUSPICIOUS" if added_keys else "CLEAN",
                "count": len(cur_keys),
                "added": len(added_keys),
            },
            "scheduled_tasks": {
                "status": "SUSPICIOUS" if added_tasks else "CLEAN",
                "count": len(cur_tasks),
                "added": len(added_tasks),
            },
            "users_and_sudoers": {
                "status": "SUSPICIOUS" if (added_users or uid0_non_root) else "CLEAN",
                "count": len(cur_users),
                "added": len(added_users) + len(uid0_non_root),
            },
            "listening_ports": {
                "status": "SUSPICIOUS" if added_ports else "CLEAN",
                "count": len(cur_ports),
                "added": len(added_ports),
            },
        }
        return {
            "scanned_at": now,
            "status": "SUSPICIOUS" if findings else "CLEAN",
            "checks": checks,
            "findings": findings,
        }
