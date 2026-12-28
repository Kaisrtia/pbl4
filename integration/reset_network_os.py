"""Reset Docker endpoints or the isolated LAN demo (--lan)."""
import argparse
import http.client
import ipaddress
import json
import subprocess
import sys
import time

from arp_cache import snapshot as arp_snapshot


def reset(compose, *, env=None):
    start = time.monotonic()
    subprocess.run([*compose, "up", "-d", "--no-deps", "--force-recreate",
                    "--wait", "--wait-timeout", "120", "target", "client"], check=True, env=env)
    elapsed = time.monotonic() - start
    print(f"Network/OS reset to Compose baseline, services healthy in {elapsed:.3f}s")
    print(f"W6 three-second deadline: {'PASS' if elapsed <= 3 else 'MISSED'}")
    return elapsed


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


def lan_request(host, port, path, deadline, method="POST"):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("LAN reset exceeded 3s")
    connection = http.client.HTTPConnection(host, port, timeout=min(remaining, 1.2))
    try:
        body = json.dumps({"source": "god-view-1-touch-reset"}) if method == "POST" else None
        connection.request(method, path, body, {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"{host}:{port}{path} HTTP {response.status}")
        data = json.loads(response.read(16384))
        if not isinstance(data, dict):
            raise ValueError("Unexpected LAN response")
        return data
    finally:
        connection.close()


def reset_lan(target, peer):
    start = time.monotonic()
    deadline = start + 3
    result = {}
    for name, host, port, action, check in (
        ("attacker", peer, 19090, "/api/runs/stop-all", "/health"),
        ("defense", target, 18080, "/api/reset", "/health"),
    ):
        try:
            before = lan_request(host, port, "/health", deadline, "GET")
            if (name == "attacker" and (before.get("service") != "attacker" or before.get("execution_mode") != "real")
                    or name == "defense" and before.get("scope") != "target-tv2"):
                raise ValueError("Unexpected service, skipping reset")
            status = lan_request(host, port, action, deadline)
            state = lan_request(host, port, check, deadline, "GET")
            if name == "attacker":
                clean = (state.get("service") == "attacker" and state.get("execution_mode") == "real"
                         and state.get("status") == "ok")
            else:
                clean = (status.get("scope") == "target-tv2" and state.get("success") is True
                         and all(state.get(k) is False for k in ("blocked", "syn_filter", "managed_arp", "managed_l2")))
            result[name] = status.get("success") is True and clean
        except (OSError, ValueError, http.client.HTTPException) as error:
            print(f"{name}: {error}", file=sys.stderr)
            result[name] = False
    elapsed = time.monotonic() - start
    return {**result, "duration_ms": round(elapsed * 1000, 2), "success": all(result.values()) and elapsed < 3}


if __name__ == "__main__":
    if sys.argv[1:2] == ["--lan"]:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--target-ip", type=ipaddress.IPv4Address, required=True)
        parser.add_argument("--peer-ip", type=ipaddress.IPv4Address, required=True)
        args = parser.parse_args(sys.argv[2:])
        from lan_scope import private_ip
        try:
            if args.target_ip == args.peer_ip:
                parser.error("Target and demo IPs must differ")
            result = reset_lan(private_ip(args.target_ip), private_ip(args.peer_ip))
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps(result))
        sys.exit(0 if result["success"] else 1)

    try:
        elapsed, endpoints = reset_and_verify(sys.argv[1:])
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Network/OS reset verification failed: {error}")
    sys.exit(reset_result(elapsed, endpoints['caches']))
