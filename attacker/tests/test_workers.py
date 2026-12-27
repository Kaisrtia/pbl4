import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
import uuid
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import common
import fd_exhaustion
import ssh_chain
import syn_flood


class Workers(unittest.TestCase):
    def tearDown(self):
        common.reset_stop()

    def test_syntax(self):
        for path in SCRIPTS.glob("*.py"):
            ast.parse(path.read_text())

    def test_invalid_input(self):
        for script in ["ssh_chain.py", "syn_flood.py", "fd_exhaustion.py"]:
            p = subprocess.run([sys.executable, str(SCRIPTS / script)], input="{}", text=True, capture_output=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertNotIn('"outcome": "OBSERVED"', p.stdout)

    def test_missing_ssh_config_never_fakes_success(self):
        config = {"schema_version": "1.0", "run_id": str(uuid.uuid4()), "scenario": "S3",
                  "parameters": {"max_fds": 16, "hold_sec": 1}, "target": {"ip": "127.0.0.1", "ssh_port": 1},
                  "ssh": {"known_hosts": "/missing-pbl4-file"}}
        p = subprocess.run([sys.executable, str(SCRIPTS / "fd_exhaustion.py")], input=json.dumps(config), text=True, capture_output=True)
        self.assertEqual(p.returncode, 3)
        self.assertEqual(json.loads(p.stdout.splitlines()[-1])["result"]["outcome"], "INCONCLUSIVE")

    def test_ec01_ssh_chain_cleanup_reconnects_after_stop_between_sessions(self):
        """EC-01: Cancellation right after client.close() still cleans remote lab dir via cleanup reconnect."""
        removed = []
        rmdir_calls = []

        def make_sftp():
            sftp = MagicMock()
            sftp.normalize.return_value = "/home/lab/pbl4-lab"
            sftp.open.return_value.__enter__.return_value = io.StringIO()
            sftp.remove.side_effect = lambda path: removed.append(path)
            sftp.rmdir.side_effect = lambda path: rmdir_calls.append(path)
            return sftp

        first_client = MagicMock()
        first_transport = MagicMock()
        first_transport.remote_version = "SSH-2.0-OpenSSH_9.6"
        first_transport.is_active.return_value = True
        first_client.get_transport.return_value = first_transport
        first_client.open_sftp.return_value = make_sftp()

        def close_first():
            first_transport.is_active.return_value = False
            common.request_stop(None, None)

        first_client.close.side_effect = close_first

        cleanup_client = MagicMock()
        cleanup_transport = MagicMock()
        cleanup_transport.is_active.return_value = True
        cleanup_client.get_transport.return_value = cleanup_transport
        cleanup_client.open_sftp.return_value = make_sftp()

        connect_calls = []

        def fake_connect(cfg, cancellable=True):
            connect_calls.append(cancellable)
            if cancellable:
                common.check_stop()
                return first_client
            return cleanup_client

        fake_sock = MagicMock()
        fake_sock.__enter__.return_value.recv.return_value = b"SSH-2.0-OpenSSH_9.6\r\n"

        cfg = {
            "schema_version": "1.0",
            "run_id": str(uuid.uuid4()),
            "scenario": "S1",
            "parameters": {},
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"sandbox": "/home/lab/pbl4-lab", "username": "lab"},
            "cleanup_pending": False,
        }

        with patch("ssh_chain.socket.create_connection", return_value=fake_sock), \
                patch("ssh_chain.connect", side_effect=fake_connect), \
                patch("ssh_chain.remote_json", return_value={"uid": 1000, "gid": 1000}), \
                patch("ssh_chain.event"):
            with self.assertRaises(common.Cancelled):
                ssh_chain.execute(cfg)

        self.assertEqual(connect_calls, [True, False])
        self.assertEqual(cfg["cleanup_pending"], False)
        self.assertEqual(len(rmdir_calls), 1)
        self.assertEqual(len(set(removed)), 2)
        cleanup_client.close.assert_called_once()

    def test_s1_hold_sec_is_cancellable_and_cleans_sandbox(self):
        """S1 holds the live SSH session for hold_sec and exits promptly on stop while cleaning up."""
        removed = []
        rmdir_calls = []
        run_id = str(uuid.uuid4())

        def make_sftp():
            sftp = MagicMock()
            sftp.normalize.return_value = "/home/lab/pbl4-lab"
            sftp.open.side_effect = lambda _path, mode="r": io.StringIO() if "w" in mode else io.BytesIO(run_id.encode())
            sftp.remove.side_effect = lambda path: removed.append(path)
            sftp.rmdir.side_effect = lambda path: rmdir_calls.append(path)
            return sftp

        client = MagicMock()
        transport = MagicMock()
        transport.remote_version = "SSH-2.0-OpenSSH_9.6"
        transport.is_active.return_value = True
        client.get_transport.return_value = transport
        client.open_sftp.side_effect = [make_sftp(), make_sftp()]

        fake_sock = MagicMock()
        fake_sock.__enter__.return_value.recv.return_value = b"SSH-2.0-OpenSSH_9.6\r\n"

        cfg = {
            "schema_version": "1.0",
            "run_id": run_id,
            "scenario": "S1",
            "parameters": {"hold_sec": 10},
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"sandbox": "/home/lab/pbl4-lab", "username": "lab"},
            "cleanup_pending": False,
        }
        timer = threading.Timer(0.08, lambda: common.request_stop(None, None))
        timer.start()
        started = time.monotonic()
        try:
            with patch("ssh_chain.socket.create_connection", return_value=fake_sock), \
                    patch("ssh_chain.connect", return_value=client), \
                    patch("ssh_chain.remote_json", return_value={"uid": 1000, "gid": 1000}), \
                    patch("ssh_chain.event"):
                with self.assertRaises(common.Cancelled):
                    ssh_chain.execute(cfg)
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(cfg["cleanup_pending"], False)
        self.assertEqual(len(rmdir_calls), 1)
        self.assertEqual(len(set(removed)), 2)

    def test_ec02_wait_stop_wakes_immediately_and_port_bounds_validated(self):
        """EC-02: wait_stop interrupts long sleeps immediately on stop signal; invalid ports rejected."""
        timer = threading.Timer(0.05, lambda: common.request_stop(None, None))
        timer.start()
        started = time.monotonic()
        try:
            with self.assertRaises(common.Cancelled):
                common.wait_stop(5.0)
        finally:
            timer.cancel()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.5)

        for bad_port in (0, -1, 65536, True, "8000", None):
            with self.assertRaises(ValueError):
                common.validate_port(bad_port, "http_port")

        bad_cfg = {
            "run_id": str(uuid.uuid4()),
            "parameters": {"pps": 10, "duration_sec": 1},
            "target": {"ip": "127.0.0.1", "http_port": 0},
        }
        fake_scapy = MagicMock()
        with patch.dict(sys.modules, {"scapy": fake_scapy, "scapy.all": fake_scapy}):
            with self.assertRaises(ValueError):
                syn_flood.execute(bad_cfg)

    def test_ec03_fd_exhaustion_skips_redundant_cancel_on_normal_completion(self):
        """EC-03: Completed S3 probe cleans work dir without writing cancel marker or blocking for done."""
        opened_files = []
        sftp = MagicMock()
        sftp.normalize.return_value = "/home/lab/pbl4-lab"

        def fake_open(path, mode="r"):
            opened_files.append((path, mode))
            return MagicMock()

        sftp.open.side_effect = fake_open
        client = MagicMock()
        client.open_sftp.return_value = sftp

        cfg = {
            "run_id": str(uuid.uuid4()),
            "parameters": {"max_fds": 16, "hold_sec": 1},
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"sandbox": "/home/lab/pbl4-lab", "username": "lab"},
            "cleanup_pending": False,
        }
        measured = {
            "opened_fds": 16, "requested_fds": 16, "soft_limit": 1024, "hard_limit": 4096,
            "hit_emfile": False, "cancelled": False, "target_service_impact": "NOT_ASSESSED",
        }
        with patch("fd_exhaustion.connect", return_value=client), \
                patch("fd_exhaustion.remote_json", return_value=measured), \
                patch("fd_exhaustion.event"):
            out = fd_exhaustion.execute(cfg)

        self.assertEqual(out["outcome"], "OBSERVED")
        self.assertEqual(out["cleanup_pending"], False)
        self.assertEqual(opened_files, [])
        sftp.stat.assert_not_called()
        sftp.rmdir.assert_called_once()

    def test_ec03_remote_fd_handles_early_cancel_cleanly(self):
        """EC-03: remote_fd.py initializes opened=0 and writes done even when cancelled immediately."""
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "cancel").write_text("stop")
            code = "import json\nCONFIG=" + repr({"work": tmp, "max_fds": 16, "hold_sec": 1}) + "\n" + \
                   (SCRIPTS / "remote_fd.py").read_text()
            proc = subprocess.run([sys.executable, "-u", "-"], input=code, text=True, capture_output=True, check=True)
            payload = json.loads(proc.stdout.strip())
            self.assertEqual(payload["opened_fds"], 0)
            self.assertTrue(payload["cancelled"])
            self.assertTrue(os.path.isfile(os.path.join(tmp, "done")))

    def test_s2_suppresses_outbound_rst_and_cleans_up_on_completion_and_cancel(self):
        """S2 installs scoped outbound RST DROP rule on LAN Linux and always removes it in finally."""
        calls = []
        rule_installed = {"active": False}

        def fake_run_iptables(*args):
            calls.append(args)
            res = MagicMock()
            if args[0] == "-C":
                res.returncode = 0 if rule_installed["active"] else 1
            elif args[0] == "-I":
                rule_installed["active"] = True
                res.returncode = 0
            elif args[0] == "-D":
                rule_installed["active"] = False
                res.returncode = 0
            else:
                res.returncode = 1
            return res

        fake_sender = MagicMock()
        fake_scapy = MagicMock()
        fake_scapy.conf.L3socket.return_value = fake_sender
        fake_scapy.RandShort.return_value = 54321
        fake_raw_sock = MagicMock()

        cfg = {
            "run_id": str(uuid.uuid4()),
            "parameters": {"pps": 2, "duration_sec": 1},
            "target": {"ip": "192.168.1.10", "http_port": 18000},
            "cleanup_pending": False,
        }

        with patch.dict(sys.modules, {"scapy": fake_scapy, "scapy.all": fake_scapy}), \
                patch("syn_flood.socket.socket", return_value=fake_raw_sock), \
                patch("syn_flood._run_iptables", side_effect=fake_run_iptables), \
                patch("syn_flood.wait_stop"), \
                patch("syn_flood.event"):
            out = syn_flood.execute(cfg)

        self.assertEqual(out["outcome"], "OBSERVED")
        self.assertEqual(out["cleanup_pending"], False)
        self.assertEqual(out["measurements"]["outbound_rst_suppressed"], True)
        self.assertEqual(out["measurements"]["send_calls_succeeded"], 2)
        self.assertFalse(rule_installed["active"])
        self.assertTrue(any(c[0] == "-I" and "192.168.1.10" in c and "18000" in c for c in calls))
        self.assertTrue(any(c[0] == "-D" and "192.168.1.10" in c and "18000" in c for c in calls))
        fake_sender.close.assert_called_once()

        # Cancellation mid-run must still remove the iptables rule cleanly
        calls.clear()
        fake_sender.reset_mock()

        def stop_on_first_wait(_sec):
            raise common.Cancelled()

        with patch.dict(sys.modules, {"scapy": fake_scapy, "scapy.all": fake_scapy}), \
                patch("syn_flood.socket.socket", return_value=fake_raw_sock), \
                patch("syn_flood._run_iptables", side_effect=fake_run_iptables), \
                patch("syn_flood.wait_stop", side_effect=stop_on_first_wait), \
                patch("syn_flood.event"):
            with self.assertRaises(common.Cancelled):
                syn_flood.execute(cfg)

        self.assertFalse(rule_installed["active"])
        self.assertEqual(cfg["cleanup_pending"], False)
        fake_sender.close.assert_called_once()

    def test_s2_falls_back_gracefully_without_iptables_permission(self):
        """S2 continues sending raw SYN cleanly when iptables lacks CAP_NET_ADMIN (e.g. Docker)."""
        fake_sender = MagicMock()
        fake_scapy = MagicMock()
        fake_scapy.conf.L3socket.return_value = fake_sender
        fake_scapy.RandShort.return_value = 54321
        fake_raw_sock = MagicMock()

        cfg = {
            "run_id": str(uuid.uuid4()),
            "parameters": {"pps": 2, "duration_sec": 1},
            "target": {"ip": "172.30.44.20", "http_port": 8000},
            "cleanup_pending": False,
        }

        denied = MagicMock(returncode=4)
        with patch.dict(sys.modules, {"scapy": fake_scapy, "scapy.all": fake_scapy}), \
                patch("syn_flood.socket.socket", return_value=fake_raw_sock), \
                patch("syn_flood._run_iptables", return_value=denied), \
                patch("syn_flood.wait_stop"), \
                patch("syn_flood.event"):
            out = syn_flood.execute(cfg)

        self.assertEqual(out["outcome"], "OBSERVED")
        self.assertEqual(out["cleanup_pending"], False)
        self.assertEqual(out["measurements"]["outbound_rst_suppressed"], False)
        self.assertEqual(out["measurements"]["send_calls_succeeded"], 2)


if __name__ == "__main__":
    unittest.main()
