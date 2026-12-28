"""Host telemetry shared by the Docker collectors and the native LAN agent."""
import argparse
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time


def tcp_counts(proc):
    states = {"01": "tcp_established", "03": "tcp_syn_recv", "06": "tcp_time_wait"}
    counts = dict.fromkeys(states.values(), 0)
    for name in ("tcp", "tcp6"):
        try:
            lines = (proc / "net" / name).read_text().splitlines()
        except FileNotFoundError:
            if name == "tcp6":
                continue
            raise
        for line in lines[1:]:
            state = states.get(line.split()[3])
            if state:
                counts[state] += 1
    return counts


def nud_states_by_ip():
    """Read Linux NUD states from iproute2 when running against live /proc (best-effort)."""
    try:
        output = subprocess.check_output(
            ["ip", "-j", "-s", "neigh", "show"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=0.45,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
        rows = json.loads(output)
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}
    states = {}
    if isinstance(rows, list):
        for row in rows:
            dst = row.get("dst")
            row_states = row.get("state") or []
            if dst and row_states:
                states[str(dst)] = str(row_states[0]).upper()
    return states


def neighbors(proc, roles, timestamp):
    nud_map = nud_states_by_ip() if proc == Path("/proc") else {}
    entries = []
    for line in (proc / "net/arp").read_text().splitlines()[1:]:
        ip, hardware, flags, mac, _, iface = line.split()
        if int(hardware, 16) == 1 and int(flags, 16) & 2:
            entry = {"ip": ip, "mac": mac.lower(), "iface": iface,
                     "role": roles.get(ip, "OTHER"), "updated_at": timestamp}
            if ip in nud_map:
                entry["nud_state"] = nud_map[ip]
            entries.append(entry)
    return entries


def _is_ssh_service_process(name):
    """Match OpenSSH daemon and active SSH/SFTP session processes on native Linux."""
    return name == "sshd" or name.startswith("sshd-") or name == "sftp-server"


def _is_s3_fd_probe(directory, name):
    """Detect the scoped S3 remote_fd.py worker (python3 -u - holding >= 8 /dev/null FDs)."""
    if not name.startswith("python3"):
        return False
    try:
        argv = [part for part in (directory / "cmdline").read_bytes().split(b"\0") if part]
        if len(argv) != 3 or not Path(argv[0].decode(errors="replace")).name.startswith("python3"):
            return False
        if argv[1:] != [b"-u", b"-"]:
            return False
        null_fds = 0
        fd_dir = directory / "fd"
        for entry in os.listdir(fd_dir):
            try:
                if os.readlink(fd_dir / entry) == "/dev/null":
                    null_fds += 1
                    if null_fds >= 8:
                        return True
            except OSError:
                continue
    except OSError:
        return False
    return False


def process_metrics(proc, application_dir=None):
    nodes = {}
    parents = {}
    busiest = None
    visible_fds = 0
    for directory in sorted(proc.glob("[0-9]*")):
        try:
            fields = dict(line.split(":", 1) for line in
                          (directory / "status").read_text(errors="replace").splitlines() if ":" in line)
            pid = int(directory.name)
            name = fields["Name"].strip()
            count_fds = True
            # On a shared Linux host, only export this checkout's Node app, active S3 FD probes,
            # and OpenSSH daemon/session processes (so S1 SSH Chain shows real child sessions).
            if application_dir is not None:
                is_app_node = (name in ("node", "node-MainThread")
                               and (directory / "cwd").readlink() == application_dir)
                is_s3_probe = (not is_app_node) and _is_s3_fd_probe(directory, name)
                is_ssh_proc = (not is_app_node) and (not is_s3_probe) and _is_ssh_service_process(name)
                if not (is_app_node or is_s3_probe or is_ssh_proc):
                    continue
                if is_ssh_proc:
                    # Do not let root-owned sshd/fd PermissionError drop sshd from pstree or skew Node/S3 FD metrics.
                    count_fds = False
            nodes[pid] = {"pid": pid, "name": name, "cmd": name,
                          "user": fields["Uid"].split()[0], "children": []}
            parents[pid] = int(fields["PPid"])
            if count_fds:
                count = len(os.listdir(directory / "fd"))
                visible_fds += count
                if busiest is None or count > busiest[0]:
                    busiest = (count, pid)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue  # Process exited or its descriptors belong to another UID.

    roots = []
    for pid, node in nodes.items():
        parent = nodes.get(parents[pid])
        (parent["children"] if parent else roots).append(node)
    metrics = {"process_count": len(nodes)}
    if busiest:
        count, pid = busiest
        metrics.update(open_fds=count, fd_pid=pid, visible_fds_total=visible_fds)
        try:
            for line in (proc / str(pid) / "limits").read_text().splitlines():
                if line.startswith("Max open files") and line.split()[3].isdigit():
                    metrics["max_fds"] = int(line.split()[3])
                    break
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            pass
    return metrics, roots


def resource_metrics(cgroup, now, previous):
    metrics = {}
    try:
        metrics["ram_used_mb"] = round(int((cgroup / "memory.current").read_text()) / 2**20, 2)
    except (FileNotFoundError, PermissionError):
        pass
    try:
        counters = dict(line.split() for line in (cgroup / "cpu.stat").read_text().splitlines())
        usage = int(counters["usage_usec"])
    except (FileNotFoundError, PermissionError, KeyError):
        return metrics, None
    if previous:
        elapsed, used = now - previous[0], usage - previous[1]
        if elapsed > 0 and used >= 0:
            metrics["cpu_percent"] = round(used / (elapsed * 10000), 2)
    return metrics, (now, usage)


def linux_resources(proc, previous):
    """Read system-wide counters on native Linux, where the root cgroup lacks memory.current."""
    memory = {}
    for line in (proc / "meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemTotal", "MemAvailable"):
            memory[key] = int(value.split()[0])
    metrics = {}
    if len(memory) == 2:
        metrics["ram_used_mb"] = round((memory["MemTotal"] - memory["MemAvailable"]) / 1024, 2)
    # guest and guest_nice are already accounted for by user and nice.
    with (proc / "stat").open() as stat:
        ticks = [int(value) for value in stat.readline().split()[1:9]]
    total, idle = sum(ticks), sum(ticks[3:5])
    if previous:
        elapsed, waiting = total - previous[0], idle - previous[1]
        if elapsed > 0 and 0 <= waiting <= elapsed:
            metrics["cpu_percent"] = round(100 * (elapsed - waiting) / elapsed, 2)
    return metrics, (total, idle)


def collect(node, client_ip, target_ip, peer_mac, previous, proc=Path("/proc"),
            cgroup=Path("/sys/fs/cgroup"), *, application_dir=None):
    timestamp = datetime.now(timezone.utc).isoformat()
    metrics, tree = process_metrics(proc, application_dir)
    metrics.update(tcp_counts(proc))
    if application_dir is None:
        resources, previous = resource_metrics(cgroup, time.monotonic(), previous)
    else:
        resources, previous = linux_resources(proc, previous)
    metrics.update(resources)
    target = node == "target-server"
    rows = neighbors(proc, {client_ip: "CLIENT", target_ip: "TARGET_SERVER"}, timestamp)
    if application_dir is not None:
        rows = [row for row in rows if row["ip"] == client_ip]
    sample = {"node": node, "ip": target_ip if target else client_ip, "timestamp": timestamp,
              "metrics": metrics, "pstree": tree, "arp_neighbors": rows}
    # The hub treats every arp_table row as a verdict. Raw observations have no verdict.
    peer_ip = client_ip if target else target_ip
    verified = [dict(row, expected_mac=peer_mac.lower(), spoofed=row["mac"] != peer_mac.lower())
                for row in rows if peer_mac and row["ip"] == peer_ip]
    if verified:
        sample["arp_table"] = verified
    return sample, previous


def publish(sample, host="godview", port=4000):
    connection = http.client.HTTPConnection(host, port, timeout=3)
    try:
        connection.request("POST", "/api/telemetry/host", json.dumps(sample),
                           {"Content-Type": "application/json"})
        status = connection.getresponse().status
        if status != 200:
            raise RuntimeError(f"God-View returned HTTP {status}")
    finally:
        connection.close()


class PollSchedule:
    """Follow short bursts without queuing overdue samples or retrying a failed hub rapidly."""

    def __init__(self):
        self.last_fds = None
        self.fast_until = 0

    def delay(self, metrics, started):
        now = time.monotonic()
        fds = metrics.get("open_fds")
        limit = metrics.get("max_fds")
        # These are sampling hints only, independent of the hub's alert rules.
        increased = fds is not None and self.last_fds is not None and fds - self.last_fds >= 8
        near_limit = fds is not None and limit and fds >= 0.8 * limit
        self.last_fds = fds
        if metrics.get("tcp_syn_recv", 0) or increased or near_limit:
            self.fast_until = now + 3
        period = 0.5 if now < self.fast_until else 2
        return max(0.25, period - (now - started))


def run(node, stop, latest):
    client_ip, target_ip = os.environ["CLIENT_IP"], os.environ["SERVER_IP"]
    peer_mac = os.environ.get("HOST_AGENT_PEER_MAC")
    previous = None
    schedule = PollSchedule()
    while not stop.is_set():
        started = time.monotonic()
        try:
            sample, previous = collect(node, client_ip, target_ip, peer_mac, previous)
            publish(sample)
            with tempfile.NamedTemporaryFile(dir=latest.parent, delete=False, mode="w") as out:
                temporary = Path(out.name)
                try:
                    json.dump(sample, out)
                    out.flush()
                    temporary.replace(latest)
                finally:
                    temporary.unlink(missing_ok=True)
        except (OSError, ValueError, http.client.HTTPException, RuntimeError) as error:
            print(f"Host telemetry ({node}): {error}", file=sys.stderr, flush=True)
            delay = 5
        else:
            delay = schedule.delay(sample["metrics"], started)
        stop.wait(delay)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node", choices=("client", "target-server"))
    args = parser.parse_args()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    run(args.node, stop, Path("/tmp/pbl4-host-telemetry.json"))
