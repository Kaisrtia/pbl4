"""Unit tests for real L2 SSH defense, key lifecycle (auto-backup/restore),
4-point backdoor scanner, and OpenSSH audit log streamer."""
import base64
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lan_scope import Scope
from lan_ssh_defense import (
    AuthorizedKeysManager,
    BackdoorScanner,
    SshPolicyManager,
    parse_public_key_line,
    validate_new_public_key,
)
from lan_ssh_audit import parse_sshd_log_line, scan_ssh_child_commands


FAKE_KEY_1 = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"A" * 36).decode("ascii") + " admin@laptop"
FAKE_KEY_2 = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"B" * 36).decode("ascii") + " backup@workstation"
FAKE_BACKDOOR_KEY = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"Z" * 36).decode("ascii") + " evil@hacker"

LAB = Scope("192.168.9.10", "192.168.9.20", "192.168.9.30")


class AuthorizedKeysLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.auth_path = Path(self.tmp.name) / ".ssh" / "authorized_keys"
        self.auth_path.parent.mkdir(parents=True)
        self.original_text = f"# initial header\n{FAKE_KEY_1}\n{FAKE_KEY_2}\n"
        self.auth_path.write_text(self.original_text, encoding="utf-8")
        self.mgr = AuthorizedKeysManager(ssh_user="lab", authorized_keys_path=self.auth_path)

    def test_rejects_private_key_explicitly(self):
        private_block = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----"
        with self.assertRaisesRegex(ValueError, "Private Key"):
            validate_new_public_key(private_block)
        with self.assertRaises(ValueError):
            validate_new_public_key("not-a-valid-key-line")

    def test_revoke_add_and_100_percent_backup_restore(self):
        keys = self.mgr.list_keys()
        self.assertEqual(len(keys), 2)
        fp1 = keys[0]["fingerprint"]
        self.assertTrue(fp1.startswith("SHA256:"))

        # Revoke key 1 -> backup becomes active
        rev = self.mgr.revoke_by_fingerprint(fp1)
        self.assertEqual(rev["revoked_count"], 1)
        self.assertTrue(rev["backup_active"])
        self.assertEqual(len(self.mgr.list_keys()), 1)

        # Add new Admin public key
        added = self.mgr.add_public_key(FAKE_BACKDOOR_KEY)
        self.assertTrue(added["added"])
        self.assertEqual(len(self.mgr.list_keys()), 2)

        # Duplicate add is idempotent
        dup = self.mgr.add_public_key(FAKE_BACKDOOR_KEY)
        self.assertFalse(dup["added"])
        self.assertTrue(dup["duplicate"])

        # Restore brings back exact original file bytes!
        restored = self.mgr.restore()
        self.assertTrue(restored["restored"])
        self.assertFalse(self.mgr.backup_active)
        self.assertEqual(self.auth_path.read_text(encoding="utf-8"), self.original_text)

    def test_out_of_band_backdoor_key_removed_on_reset_and_never_resurrected(self):
        # 1. Attacker plants backdoor key directly over SSH (outside AuthorizedKeysManager)
        self.auth_path.write_text(self.original_text + FAKE_BACKDOOR_KEY + "\n", encoding="utf-8")
        self.assertEqual(len(self.mgr.list_keys()), 3)
        self.assertTrue(self.mgr.backup_active)

        # 2. RESET LAB (restore) removes out-of-band backdoor key completely
        res = self.mgr.restore()
        self.assertTrue(res["restored"])
        self.assertEqual(self.auth_path.read_text(encoding="utf-8"), self.original_text)
        self.assertEqual(len(self.mgr.list_keys()), 2)

        # 3. Attacker plants backdoor again -> Admin clicks THU HỒI -> then Admin clicks RESET LAB
        #    Backdoor key MUST NOT come back after RESET LAB!
        self.auth_path.write_text(self.original_text + FAKE_BACKDOOR_KEY + "\n", encoding="utf-8")
        bd_fp = parse_public_key_line(FAKE_BACKDOOR_KEY)["fingerprint"]
        rev = self.mgr.revoke_by_fingerprint(bd_fp)
        self.assertEqual(rev["revoked_count"], 1)
        self.assertEqual(len(self.mgr.list_keys()), 2)
        self.mgr.restore()
        self.assertEqual(self.auth_path.read_text(encoding="utf-8"), self.original_text)
        self.assertNotIn("evil@hacker", self.auth_path.read_text(encoding="utf-8"))

    def test_preexisting_demo_backdoor_key_detected_and_deleted_on_reset(self):
        demo_bd = (
            "ssh-ed25519 "
            + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"X" * 36).decode("ascii")
            + " pbl4-demo-backdoor-key"
        )
        # Simulate Machine 1 starting lan_defense.py when a leftover demo backdoor key is ALREADY in authorized_keys
        self.auth_path.write_text(self.original_text + demo_bd + "\n", encoding="utf-8")
        mgr = AuthorizedKeysManager(ssh_user="lab", authorized_keys_path=self.auth_path)
        with patch.object(BackdoorScanner, "_read_listening_ports", return_value={22, 18000}):
            scanner = BackdoorScanner(mgr)
            report = scanner.scan()
        self.assertEqual(report["status"], "SUSPICIOUS")
        self.assertTrue(any(f["category"] == "authorized_keys" for f in report["findings"]))
        self.assertTrue(mgr.backup_active)

        # RESET LAB calls restore() -> demo backdoor key MUST be deleted from disk
        res = mgr.restore()
        self.assertTrue(res["restored"])
        self.assertEqual(self.auth_path.read_text(encoding="utf-8"), self.original_text)
        self.assertNotIn("pbl4-demo-backdoor-key", self.auth_path.read_text(encoding="utf-8"))
        self.assertEqual(len(mgr.list_keys()), 2)


class SshPolicyManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.sshd_cfg = root / "sshd_config"
        self.dropin_dir = root / "sshd_config.d"
        self.dropin_dir.mkdir()
        self.sshd_cfg.write_text("Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n", encoding="utf-8")
        self.dropin = self.dropin_dir / "99-pbl4-l2.conf"

    @patch("lan_ssh_defense.find_peer_ssh_pids", return_value=[4201])
    @patch("lan_ssh_defense.os.kill")
    @patch("lan_ssh_defense.run_sys")
    def test_apply_writes_dropin_reloads_sshd_kills_sessions_and_restores(self, run_sys, kill_mock, _pids):
        run_sys.return_value = subprocess.CompletedProcess(["cmd"], 0, "", "")
        mgr = SshPolicyManager(LAB, "wlan0", dropin_path=self.dropin, sshd_config=self.sshd_cfg)

        on = mgr.apply(True)
        self.assertTrue(on["ssh_policy_active"])
        self.assertEqual(on["ssh_policy_mode"], "sshd_dropin")
        self.assertEqual(on["killed_pids"], [4201])
        self.assertTrue(self.dropin.is_file())
        content = self.dropin.read_text(encoding="utf-8")
        self.assertIn(f"Match Address {LAB.peer}", content)
        self.assertIn("DenyUsers *", content)
        kill_mock.assert_called_once()

        off = mgr.apply(False)
        self.assertFalse(off["ssh_policy_active"])
        self.assertTrue(off["removed_dropin"])
        self.assertFalse(self.dropin.exists())


class BackdoorScannerTests(unittest.TestCase):
    def test_detects_injected_ssh_key_cron_user_and_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            auth = root / ".ssh" / "authorized_keys"
            auth.parent.mkdir(parents=True)
            auth.write_text(FAKE_KEY_1 + "\n", encoding="utf-8")
            passwd = root / "passwd"
            passwd.write_text("root:x:0:0:root:/root:/bin/bash\nlab:x:1000:1000::/home/lab:/bin/bash\n", encoding="utf-8")
            cron_d = root / "cron.d"
            sudoers_d = root / "sudoers.d"
            systemd_d = root / "systemd"
            for d in (cron_d, sudoers_d, systemd_d):
                d.mkdir()

            km = AuthorizedKeysManager(ssh_user="lab", authorized_keys_path=auth)
            with patch.object(BackdoorScanner, "_read_listening_ports", return_value={22, 18000}):
                scanner = BackdoorScanner(km, extra_paths={
                    "passwd": passwd,
                    "cron_d": cron_d,
                    "sudoers_d": sudoers_d,
                    "systemd_system": systemd_d,
                })
                clean = scanner.scan()
            self.assertEqual(clean["status"], "CLEAN")
            self.assertEqual(clean["findings"], [])

            # Simulate attacker persistence: add SSH key, cronjob, uid-0 backdoor user, and port 4444
            auth.write_text(FAKE_KEY_1 + "\n" + FAKE_BACKDOOR_KEY + "\n", encoding="utf-8")
            (cron_d / "evil-cron").write_text("* * * * * root /tmp/shell.sh\n", encoding="utf-8")
            passwd.write_text(passwd.read_text() + "ghost:x:0:0::/root:/bin/sh\n", encoding="utf-8")
            with patch.object(BackdoorScanner, "_read_listening_ports", return_value={22, 18000, 4444}):
                dirty = scanner.scan()

            self.assertEqual(dirty["status"], "SUSPICIOUS")
            categories = {f["category"] for f in dirty["findings"]}
            self.assertEqual(categories, {"authorized_keys", "scheduled_tasks", "users_and_sudoers", "listening_ports"})


class SshAuditParserTests(unittest.TestCase):
    def test_parses_fingerprint_sftp_and_proc_commands(self):
        ctx = {}
        line1 = "2026-12-28T17:10:01+0700 target sshd-session[8812]: Accepted publickey for lab from 172.20.10.4 port 51234 ssh2: ED25519 SHA256:AbCdEf1234567890"
        ev1 = parse_sshd_log_line(line1, session_ctx=ctx)
        self.assertEqual(ev1["event_type"], "AUTH_ACCEPTED")
        self.assertEqual(ev1["fingerprint"], "SHA256:AbCdEf1234567890")
        self.assertEqual(ev1["src_ip"], "172.20.10.4")
        self.assertEqual(ev1["user"], "lab")

        line2 = '2026-12-28T17:10:02+0700 target internal-sftp[8815]: open "/app/data/public/rd-confidential-hardware-blueprint.pdf" flags READ mode 0666'
        ev2 = parse_sshd_log_line(line2, session_ctx=ctx)
        self.assertEqual(ev2["event_type"], "SFTP_ACCESS")
        self.assertEqual(ev2["file_path"], "/app/data/public/rd-confidential-hardware-blueprint.pdf")
        self.assertEqual(ev2["fingerprint"], "SHA256:AbCdEf1234567890")

        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            p_sshd = proc / "8812"
            p_sshd.mkdir()
            (p_sshd / "status").write_text("Name:\tsshd-session\nPPid:\t1\n")
            (p_sshd / "cmdline").write_bytes(b"sshd-session: lab [priv]\0")

            # 2-hop fork: sshd [priv] (8812) -> sshd user session (8815) -> python3 -u - (8819)
            p_sshd_child = proc / "8815"
            p_sshd_child.mkdir()
            (p_sshd_child / "status").write_text("Name:\tsshd-session\nPPid:\t8812\n")
            (p_sshd_child / "cmdline").write_bytes(b"sshd-session: lab@notty\0")

            p_py = proc / "8819"
            p_py.mkdir()
            (p_py / "status").write_text("Name:\tpython3\nPPid:\t8815\n")
            (p_py / "cmdline").write_bytes(b"python3\0-u\0-\0")

            # Unrelated admin SSH session (PID 5000 not in ctx) must NOT bleed into attacker session
            p_admin_sshd = proc / "5000"
            p_admin_sshd.mkdir()
            (p_admin_sshd / "status").write_text("Name:\tsshd-session\nPPid:\t1\n")
            (p_admin_sshd / "cmdline").write_bytes(b"sshd-session: lab@pts/0\0")

            p_admin_tool = proc / "5001"
            p_admin_tool.mkdir()
            (p_admin_tool / "status").write_text("Name:\therdr-core\nPPid:\t5000\n")
            (p_admin_tool / "cmdline").write_bytes(b"/home/lab/.local/bin/herdr-core\0connect\0")

            cmds = scan_ssh_child_commands(proc=proc, seen_pids=set(), session_ctx=ctx)
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0]["event_type"], "COMMAND_EXEC")
            self.assertEqual(cmds[0]["command"], "python3 -u -")
            self.assertEqual(cmds[0]["fingerprint"], "SHA256:AbCdEf1234567890")


if __name__ == "__main__":
    unittest.main()
