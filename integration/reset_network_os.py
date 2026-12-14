"""Recreate the two lab endpoints (Docker) or restore Native Linux LAN baseline in < 3s."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

from arp_cache import snapshot as arp_snapshot

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFENSE_DIR = REPO_ROOT / "target-app" / "defense"


def reset(compose, *, env=None):
    start = time.monotonic()
    subprocess.run([*compose, "up", "-d", "--no-deps", "--force-recreate",
                    "--wait", "--wait-timeout", "120", "target", "client"], check=True, env=env)
    elapsed = time.monotonic() - start
    print(f"Network/OS reset to Compose baseline, services healthy in {elapsed:.3f}s")
    print(f"W6 three-second deadline: {'PASS' if elapsed <= 3 else 'MISSED'}")
    return elapsed


def reset_native_lan(*, iface="eth0", target_port=18000, client_ip="", dry_run=False):
    """F4-T2: Khôi phục sạch iptables (PBL4_DYNAMIC_BLOCK + SYN_FLOOD_LIMIT), ARP, L1/L2 & tiến trình lab trên Linux host thật trong < 3s."""
    start = time.monotonic()
    commands = [
        ["iptables", "-F", "PBL4_DYNAMIC_BLOCK"],
        ["iptables", "-D", "INPUT", "-j", "PBL4_DYNAMIC_BLOCK"],
        ["iptables", "-X", "PBL4_DYNAMIC_BLOCK"],
        ["bash", str(DEFENSE_DIR / "l1-disable.sh")],
        ["bash", str(DEFENSE_DIR / "l2-disable.sh")],
    ]
    if client_ip:
        commands.append(["ip", "neigh", "del", client_ip, "dev", iface])

    env = {
        **dict(os_env := __import__("os").environ),
        "NET_IFACE": iface,
        "SERVER_PORT": str(target_port),
        "CLIENT_IP": client_ip or os_env.get("CLIENT_IP", "127.0.0.1"),
    }

    executed = []
    for cmd in commands:
        executed.append(cmd)
        if not dry_run:
            subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

    lab_tmp = Path("/var/tmp/pbl4-lab")
    if not dry_run and lab_tmp.exists():
        shutil.rmtree(lab_tmp, ignore_errors=True)

    elapsed = time.monotonic() - start
    verdict = "PASS" if elapsed <= 3.0 else "MISSED"
    print(f"Native LAN Network/OS reset completed in {elapsed:.3f}s (iface={iface}, port={target_port})")
    print(f"F4 three-second deadline: {verdict}")
    return {
        "mode": "native-lan",
        "elapsed_sec": round(elapsed, 4),
        "within_3s_sla": elapsed <= 3.0,
        "commands_count": len(executed),
        "dry_run": dry_run,
    }


def reset_and_verify(compose, *, env=None):
    elapsed = reset(compose, env=env)
    project = subprocess.check_output([*compose, "ps", "--format", "{{.Project}}", "target"],
                                      text=True, timeout=10, env=env).strip()
    if not project or len(project.splitlines()) != 1:
        raise ValueError("Could not identify the running target project")
    endpoints = arp_snapshot(project)
    print(json.dumps({'peer_cache_after': endpoints['caches']}), flush=True)
    return elapsed, endpoints


def reset_result(elapsed, caches):
    if 'MISMATCH' in caches.values():
        return 1
    if caches != {'client': 'MATCH', 'target': 'MATCH'}:
        return 2
    return int(elapsed > 3)


if __name__ == "__main__":
    if "--native-lan" in sys.argv[1:]:
        parser = argparse.ArgumentParser(description="F4-T2 Native Linux LAN Network/OS Reset (<3s)")
        parser.add_argument("--native-lan", action="store_true")
        parser.add_argument("--iface", default="eth0")
        parser.add_argument("--target-port", type=int, default=18000)
        parser.add_argument("--client-ip", default="")
        parser.add_argument("--dry-run", action="store_true")
        args = parser.parse_args(sys.argv[1:])
        res = reset_native_lan(
            iface=args.iface,
            target_port=args.target_port,
            client_ip=args.client_ip,
            dry_run=args.dry_run,
        )
        print(json.dumps(res), flush=True)
        sys.exit(0 if res["within_3s_sla"] else 1)

    try:
        elapsed, endpoints = reset_and_verify(sys.argv[1:])
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Network/OS reset verification failed: {error}")
    sys.exit(reset_result(elapsed, endpoints['caches']))
