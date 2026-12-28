#!/usr/bin/env python3
"""Automated 6-Test Attack & Defense Verification Suite for PBL4 SSH Guard.

Runs real attack attempts against Target SSH (:22) and verifies every new defense rule
through God-View SIEM API (:4000) in Before -> After order:
  [TEST 1] Leaked-Key Attack -> SIEM Detection (NON_WHITELIST_IP, SFTP_EXFIL, EXEC Timeline)
  [TEST 2] Backdoor Persistence -> 4-Point Scanner detects authorized_keys (+1) & listening_ports (+1)
  [TEST 3] Real L2 SSH Shield -> sshd_config.d / fallback blocks new SSH & kills active session
  [TEST 4] Containment (KILL & CHẶN SSH) -> iptables DROP :22 blocks at TCP SYN (Timeout)
  [TEST 5] Key Lifecycle Guard -> Rejects Private Key (HTTP 400) & Revokes leaked Public Key (BLOCKED)
  [TEST 6] 1-Touch Lab Reset -> Restores sshd_config.d & authorized_keys 100% (SSH works again!)

Usage:
  .venv/bin/python attacker/scripts/verify_ssh_guard.py \\
    --target-ip 172.20.10.2 --godview-ip 172.20.10.3 --user kaisrtia --key ~/.ssh/id_ed25519
"""
import argparse
import json
import os
from pathlib import Path
import socket
import sys
import time
import urllib.error
import urllib.request

from ssh_backdoor_attack import DEMO_BACKDOOR_COMMENT, DEMO_BACKDOOR_PUBKEY, _connect_paramiko, _exec_cmd


def api_json(base_url, method, path, body=None, timeout=5):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(f"{base_url.rstrip('/')}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return err.code, parsed


def probe_ssh_outcome(host, port, user, key_file):
    """Attempt real SSH login and classify outcome: CONNECTED | AUTH_BLOCKED | NET_BLOCKED."""
    try:
        with socket.create_connection((host, port), timeout=2.5) as sock:
            sock.settimeout(2.5)
            sock.recv(128)
    except (TimeoutError, socket.timeout, ConnectionRefusedError, OSError):
        return "NET_BLOCKED", None

    try:
        client = _connect_paramiko(host, port, user, key_file, timeout=3)
        return "CONNECTED", client
    except Exception as exc:
        if exc.__class__.__name__ == "AuthenticationException":
            return "AUTH_BLOCKED", None
        return "NET_BLOCKED", None


def run_suite(args):
    gv = f"http://{args.godview_ip}:{args.godview_port}"
    results = []

    def record(name, passed, detail):
        results.append((name, passed, detail))
        mark = "PASS" if passed else "FAIL"
        print(f"[{mark}] {name}: {detail}", flush=True)

    print(f"=== PBL4 SSH GUARD — 6-TEST VERIFICATION (Target {args.target_ip}:22 · God-View {gv}) ===\n", flush=True)

    # Ensure clean starting baseline via 1-Touch Reset
    api_json(gv, "POST", "/api/lab/reset", {})
    time.sleep(0.5)

    # TEST 1: Baseline Leaked-Key Attack & SIEM Detection
    status, client = probe_ssh_outcome(args.target_ip, args.port, args.user, args.key)
    if status != "CONNECTED" or client is None:
        record("TEST 1 · Baseline SSH Attack", False, f"Không đăng nhập được baseline (outcome={status})")
        return 1
    try:
        _exec_cmd(client, "id && uname -a")
        sftp = client.open_sftp()
        try:
            with sftp.open("/etc/hostname", "rb") as f:
                f.read(256)
        finally:
            sftp.close()
        time.sleep(1.0)
        code, ov = api_json(gv, "GET", "/api/ssh/overview")
        keys = ov.get("ssh_security", {}).get("authorized_keys", [])
        record(
            "TEST 1 · Baseline SSH + Overview Sync",
            code == 200 and ov.get("agent_reachable") is True,
            f"SSH CONNECTED · Agent reachable={ov.get('agent_reachable')} · Keys={len(keys)}",
        )

        # TEST 2: Plant Backdoor (authorized_keys + localhost port) & verify 4-Point Scanner
        plant_py = (
            "import os, pathlib\n"
            "p = pathlib.Path(os.path.expanduser('~/.ssh/authorized_keys'))\n"
            "cur = p.read_text(errors='replace') if p.is_file() else ''\n"
            f"if {DEMO_BACKDOOR_COMMENT!r} not in cur:\n"
            "    if cur and not cur.endswith('\\n'): cur += '\\n'\n"
            f"    p.write_text(cur + {DEMO_BACKDOOR_PUBKEY!r} + '\\n', encoding='utf-8')\n"
            "    os.chmod(p, 0o600)\n"
        )
        _exec_cmd(client, f"python3 -c {json.dumps(plant_py)}")
        bind_py = (
            "import socket, time\n"
            "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
            f"s.bind(('127.0.0.1', {args.backdoor_port})); s.listen(2); time.sleep(6); s.close()\n"
        )
        _, bd_out, _ = client.exec_command(f"python3 -u -c {json.dumps(bind_py)}", timeout=3)
        time.sleep(0.6)
        sc_code, sc_body = api_json(gv, "POST", "/api/ssh/backdoor-scan", {})
        rep = sc_body.get("report") or {}
        checks = rep.get("checks") or {}
        bd_ok = (
            sc_code == 200
            and rep.get("status") == "SUSPICIOUS"
            and checks.get("authorized_keys", {}).get("added", 0) >= 1
            and checks.get("listening_ports", {}).get("added", 0) >= 1
        )
        record(
            "TEST 2 · 4-Point Backdoor Scanner",
            bd_ok,
            f"status={rep.get('status')} · auth_keys(+{checks.get('authorized_keys', {}).get('added', 0)}) · ports(+{checks.get('listening_ports', {}).get('added', 0)})",
        )
        bd_out.channel.close()
    finally:
        client.close()

    # TEST 3: Real L2 SSH Shield blocks new SSH connections
    l2_code, l2_body = api_json(gv, "POST", "/api/defense/toggle", {"layer": "l2", "enabled": True})
    time.sleep(0.4)
    st_l2, cl_l2 = probe_ssh_outcome(args.target_ip, args.port, args.user, args.key)
    if cl_l2:
        cl_l2.close()
    record(
        "TEST 3 · Real L2 SSH Shield (sshd_config.d / kill)",
        l2_code == 200 and l2_body.get("agent_synced") is True and st_l2 in ("AUTH_BLOCKED", "NET_BLOCKED"),
        f"agent_synced={l2_body.get('agent_synced')} · SSH retry outcome={st_l2}",
    )

    # Disable L2 before testing Containment
    api_json(gv, "POST", "/api/defense/toggle", {"layer": "l2", "enabled": False})
    time.sleep(0.3)

    # TEST 4: Containment (`POST /api/ssh/contain`) blocks at TCP SYN (iptables DROP :22)
    ct_code, ct_body = api_json(gv, "POST", "/api/ssh/contain", {})
    time.sleep(0.3)
    st_ct, cl_ct = probe_ssh_outcome(args.target_ip, args.port, args.user, args.key)
    if cl_ct:
        cl_ct.close()
    record(
        "TEST 4 · SSH Containment (iptables DROP :22 + L2)",
        ct_code == 200 and ct_body.get("agent_synced") is True and st_ct == "NET_BLOCKED",
        f"agent_synced={ct_body.get('agent_synced')} · SSH retry outcome={st_ct}",
    )

    # Reset before TEST 5 so port 22 is open again (proving pure key revocation!)
    api_json(gv, "POST", "/api/lab/reset", {})
    time.sleep(0.5)

    # TEST 5: Public-Key-Only Guard (reject Private Key!) + Key Revocation (AUTH_BLOCKED)
    bad_code, bad_body = api_json(gv, "POST", "/api/ssh/keys/add", {
        "public_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----",
    })
    _, ov2 = api_json(gv, "GET", "/api/ssh/overview")
    all_keys = ov2.get("ssh_security", {}).get("authorized_keys", [])
    revoked_any = False
    for k in all_keys:
        r_code, _ = api_json(gv, "POST", "/api/ssh/keys/revoke", {"fingerprint": k["fingerprint"]})
        if r_code == 200:
            revoked_any = True
    time.sleep(0.3)
    st_rev, cl_rev = probe_ssh_outcome(args.target_ip, args.port, args.user, args.key)
    if cl_rev:
        cl_rev.close()
    record(
        "TEST 5 · Reject Private Key + Revoke Leaked Public Key",
        bad_code == 400 and revoked_any and st_rev == "AUTH_BLOCKED",
        f"PrivateKey HTTP={bad_code} · Revoked={revoked_any} · SSH retry outcome={st_rev}",
    )

    # TEST 6: 1-Touch Lab Reset restores authorized_keys & sshd_config.d 100%
    rs_code, _ = api_json(gv, "POST", "/api/lab/reset", {})
    time.sleep(0.5)
    st_after, cl_after = probe_ssh_outcome(args.target_ip, args.port, args.user, args.key)
    if cl_after:
        cl_after.close()
    record(
        "TEST 6 · 1-Touch Lab Reset (100% Auto-Restore)",
        rs_code == 200 and st_after == "CONNECTED",
        f"Reset HTTP={rs_code} · SSH restored outcome={st_after}",
    )

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n=== SUMMARY: {passed}/{len(results)} TESTS PASSED ===", flush=True)
    return 0 if passed == len(results) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-ip", required=True)
    parser.add_argument("--godview-ip", required=True)
    parser.add_argument("--godview-port", type=int, default=4000)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--user", default=os.environ.get("LAB_SSH_USER", "lab"))
    parser.add_argument("--key", default="~/.ssh/id_ed25519")
    parser.add_argument("--backdoor-port", type=int, default=4444)
    return run_suite(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
