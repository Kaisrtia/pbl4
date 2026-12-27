"""Reversible, Target-only L2 control. No changes to accounts or host sysctls."""
from pathlib import Path
import pwd
import resource

from lan_agent import APP_DIR


def applications(proc=Path("/proc"), cgroup=Path("/sys/fs/cgroup")):
    apps = []
    for pid in proc.glob("[0-9]*"):
        try:
            if (pid / "cwd").readlink() != APP_DIR or (pid / "comm").read_text().strip() not in ("node", "node-MainThread"):
                continue
            if b"dist/main.js" not in (pid / "cmdline").read_bytes().split(b"\0"):
                continue
            uid = int(next(line for line in (pid / "status").read_text().splitlines()
                           if line.startswith("Uid:")).split()[2])
            limits = next(line for line in (pid / "limits").read_text().splitlines()
                          if line.startswith("Max open files")).split()[3:5]
            groups = [line[3:] for line in (pid / "cgroup").read_text().splitlines() if line.startswith("0::")]
            values = {}
            if groups:
                folder = (cgroup / groups[0].lstrip("/")).resolve()
                if folder.is_relative_to(cgroup):
                    for name in ("cpu.max", "memory.max", "pids.max"):
                        if (folder / name).is_file():
                            values[name] = (folder / name).read_text().strip()
            try:
                nologin = uid != 0 and Path(pwd.getpwuid(uid).pw_shell).name == "nologin"
            except KeyError:
                nologin = False
            apps.append(dict(pid=int(pid.name), effective_uid=uid, nologin=nologin, nofile=limits, cgroup=values))
        except (FileNotFoundError, ProcessLookupError, PermissionError, StopIteration):
            continue
    return apps


def start_time(pid):
    # Field 22 after removing PID and the parenthesized comm.
    stat = (Path("/proc") / str(pid) / "stat").read_text()
    return stat.rsplit(")", 1)[1].split()[19]


def target():
    net = Path("/proc/self/ns/net").readlink()
    matches = []
    for app in applications():
        proc = Path("/proc") / str(app["pid"])
        if (proc / "ns/net").readlink() == net:
            matches.append((app["pid"], start_time(app["pid"])))
    if len(matches) != 1:
        raise RuntimeError("Cần đúng một tiến trình ElectroShop dist/main.js trong namespace của Target")
    return matches[0]


class TargetLimits:
    def __init__(self):
        self.saved = None

    def apply(self, enabled):
        if not enabled and self.saved is None:
            return {}
        if self.saved:
            # A dead process has already released its limits. Never restore onto a reused PID.
            (old_pid, started), _, _ = self.saved
            try:
                exited = start_time(old_pid) != started
            except (FileNotFoundError, ProcessLookupError):
                exited = True
            if exited:
                self.saved = None
                if not enabled:
                    return {}
        identity = target()
        pid = identity[0]
        current = resource.prlimit(pid, resource.RLIMIT_NOFILE)
        if self.saved:
            original_id, original, limited = self.saved
            if original_id != identity or current != limited:
                raise RuntimeError("Tiến trình hoặc giới hạn đã đổi, từ chối ghi đè")
        else:
            original = current
            soft, hard = original
            limited = (1024 if soft == resource.RLIM_INFINITY else min(soft, 1024), hard)

        if enabled:
            cookies = int(Path("/proc/sys/net/ipv4/tcp_syncookies").read_text())
            if cookies != 1:
                raise RuntimeError("Máy 1 chưa bật tcp_syncookies=1")
        desired = limited if enabled else original
        if current != desired:
            if start_time(pid) != identity[1]:
                raise RuntimeError("Target đã khởi động lại")
            resource.prlimit(pid, resource.RLIMIT_NOFILE, desired)
        if enabled:
            self.saved = (identity, original, limited)
        if resource.prlimit(pid, resource.RLIMIT_NOFILE) != desired:
            raise RuntimeError("Không xác nhận được giới hạn của Target")
        if not enabled:
            self.saved = None
        return {"soft_nofile": desired[0], "hard_nofile": desired[1]}
