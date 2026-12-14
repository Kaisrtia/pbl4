"""F4-T2: đọc bằng chứng Linux cục bộ, không sửa hệ thống."""
import argparse
import json
from pathlib import Path
import pwd
import sys

from lan_agent import APP_DIR
from lan_defense import ERRORS, Firewall
from lan_scope import arguments, from_args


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


def os_checks(apps, cookies):
    def constrained(app):
        cpu = app["cgroup"].get("cpu.max", "").split()
        return (len(cpu) == 2 and cpu[0].isdigit() and int(cpu[0]) > 0 and cpu[0] == cpu[1]
                and app["cgroup"].get("memory.max") == str(512 * 1024**2)
                and app["cgroup"].get("pids.max") == "128")

    return {"syncookies": cookies == 1,
            "nofile": bool(apps) and all(app["nofile"] == ["1024", "1024"] for app in apps),
            "nologin": bool(apps) and all(app["nologin"] for app in apps),
            "cgroup": bool(apps) and all(map(constrained, apps))}


def main():
    if "--os-only" in sys.argv:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--os-only", action="store_true")
    else:
        parser = arguments(__doc__)
        parser.add_argument("--monitor-mac", required=True, type=str.lower)
        parser.add_argument("--expect", choices=("shield", "blocked", "clean"), required=True)
    args = parser.parse_args()
    apps = applications()
    cookies = int(Path("/proc/sys/net/ipv4/tcp_syncookies").read_text())
    evidence = {"apps": apps, "tcp_syncookies": cookies, "l2": os_checks(apps, cookies)}
    if hasattr(args, "expect"):
        scope = from_args(args)
        firewall = Firewall(scope, scope.interface(), args.monitor_mac)
        row = firewall.neighbor()
        static = "PERMANENT" in row.get("state", [])
        shield = args.expect != "clean"
        evidence.update(neighbor=row, l1={
            "arp": row.get("lladdr") == args.monitor_mac and static == shield,
            "syn_filter": firewall.installed("syn") == shield,
            "ip_ban": firewall.installed("ban") == (args.expect == "blocked"),
        })
    print(json.dumps(evidence, indent=2))
    return int(not all(evidence["l2"].values()) or not all(evidence.get("l1", {}).values()))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ERRORS as error:
        sys.exit(f"Chưa đọc được bằng chứng: {error}")
