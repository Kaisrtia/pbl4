import ast
import json
import subprocess
import sys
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
import ssh_chain


class Workers(unittest.TestCase):
    def tearDown(self):
        common.reset_stop()

    def test_syntax(self):
        for path in SCRIPTS.glob("*.py"):
            ast.parse(path.read_text())

    def test_invalid_input(self):
        for script in ["ssh_chain.py", "arp_spoof.py"]:
            p = subprocess.run([sys.executable, str(SCRIPTS / script)], input="{}", text=True, capture_output=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertNotIn('"outcome": "OBSERVED"', p.stdout)

    def test_missing_ssh_config_never_fakes_success(self):
        config = {
            "schema_version": "1.0",
            "run_id": str(uuid.uuid4()),
            "scenario": "S1",
            "parameters": {"hold_sec": 0},
            "target": {"ip": "127.0.0.1", "ssh_port": 1},
            "ssh": {"known_hosts": "/missing-pbl4-file", "username": "lab"},
        }
        p = subprocess.run([sys.executable, str(SCRIPTS / "ssh_chain.py")], input=json.dumps(config), text=True, capture_output=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout.splitlines()[-1])["result"]["outcome"], "INCONCLUSIVE")

    def test_s1_connects_extracts_target_doc_and_closes_cleanly(self):
        client = MagicMock()
        transport = MagicMock()
        transport.remote_version = "SSH-2.0-OpenSSH_9.6"
        client.get_transport.return_value = transport
        sftp = MagicMock()
        sftp.open.return_value.__enter__.return_value.read.return_value = b"PBL4 Mock Document\n"
        client.open_sftp.return_value = sftp
        fake_sock = MagicMock()
        fake_sock.__enter__.return_value.recv.return_value = b"SSH-2.0-OpenSSH_9.6\r\n"

        cfg = {
            "schema_version": "1.0",
            "run_id": str(uuid.uuid4()),
            "scenario": "S1",
            "parameters": {"hold_sec": 0, "target_file": "sample_report.txt"},
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"username": "lab"},
            "cleanup_pending": False,
        }

        remote_responses = [
            {"uid": 1000, "gid": 1000, "hostname": "target"},
            {
                "found": True,
                "docs_dir": "/app/data/public",
                "filename": "sample_report.txt",
                "remote_path": "/app/data/public/sample_report.txt",
                "available_files": ["rd-confidential-hardware-blueprint.pdf", "sample_report.txt"],
            },
        ]

        with patch("ssh_chain.socket.create_connection", return_value=fake_sock), \
                patch("ssh_chain.connect", return_value=client), \
                patch("ssh_chain.remote_json", side_effect=remote_responses), \
                patch("ssh_chain.event"):
            out = ssh_chain.execute(cfg)

        self.assertEqual(out["outcome"], "OBSERVED")
        self.assertEqual(out["cleanup_pending"], False)
        self.assertEqual(len(out["measurements"]["stages"]), 3)
        captured = out["measurements"]["captured_file"]
        self.assertEqual(captured["filename"], "sample_report.txt")
        self.assertEqual(captured["remote_path"], "/app/data/public/sample_report.txt")
        self.assertEqual(captured["size_bytes"], 19)
        self.assertEqual(captured["content"], "PBL4 Mock Document\n")
        self.assertEqual(len(captured["sha256"]), 64)
        sftp.close.assert_called_once()
        client.close.assert_called_once()

    def test_s1_rejects_invalid_target_file_values(self):
        for bad_name in ("", "   ", "bad\x00file", "line1\nline2", "a" * 513, 123):
            cfg = {
                "schema_version": "1.0",
                "run_id": str(uuid.uuid4()),
                "scenario": "S1",
                "parameters": {"hold_sec": 0, "target_file": bad_name},
                "target": {"ip": "127.0.0.1", "ssh_port": 22},
                "ssh": {"username": "lab"},
            }
            with self.assertRaises(ValueError):
                ssh_chain.execute(cfg)

    def test_s1_accepts_arbitrary_custom_path(self):
        client = MagicMock()
        transport = MagicMock()
        transport.remote_version = "SSH-2.0-OpenSSH_9.6"
        client.get_transport.return_value = transport
        sftp = MagicMock()
        sftp.open.return_value.__enter__.return_value.read.return_value = b"target-host\n"
        client.open_sftp.return_value = sftp
        fake_sock = MagicMock()
        fake_sock.__enter__.return_value.recv.return_value = b"SSH-2.0-OpenSSH_9.6\r\n"

        cfg = {
            "schema_version": "1.0",
            "run_id": str(uuid.uuid4()),
            "scenario": "S1",
            "parameters": {"hold_sec": 0, "target_file": "/etc/hostname"},
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"username": "lab"},
            "cleanup_pending": False,
        }
        remote_responses = [
            {"uid": 1000, "gid": 1000, "hostname": "target"},
            {
                "found": True,
                "docs_dir": "/app/data/public",
                "filename": "hostname",
                "remote_path": "/etc/hostname",
                "available_files": ["sample_report.txt"],
            },
        ]
        with patch("ssh_chain.socket.create_connection", return_value=fake_sock), \
                patch("ssh_chain.connect", return_value=client), \
                patch("ssh_chain.remote_json", side_effect=remote_responses), \
                patch("ssh_chain.event"):
            out = ssh_chain.execute(cfg)

        self.assertEqual(out["outcome"], "OBSERVED")
        self.assertEqual(out["measurements"]["captured_file"]["remote_path"], "/etc/hostname")
        self.assertEqual(out["measurements"]["captured_file"]["content"], "target-host\n")
        sftp.close.assert_called_once()
        client.close.assert_called_once()

    def test_s1_hold_sec_is_cancellable_and_closes_client(self):
        client = MagicMock()
        transport = MagicMock()
        transport.remote_version = "SSH-2.0-OpenSSH_9.6"
        client.get_transport.return_value = transport
        sftp = MagicMock()
        sftp.open.return_value.__enter__.return_value.read.return_value = b"PBL4 Mock Document\n"
        client.open_sftp.return_value = sftp
        fake_sock = MagicMock()
        fake_sock.__enter__.return_value.recv.return_value = b"SSH-2.0-OpenSSH_9.6\r\n"

        cfg = {
            "schema_version": "1.0",
            "run_id": str(uuid.uuid4()),
            "scenario": "S1",
            "parameters": {"hold_sec": 10},
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"username": "lab"},
            "cleanup_pending": False,
        }
        remote_responses = [
            {"uid": 1000, "gid": 1000, "hostname": "target"},
            {
                "found": True,
                "docs_dir": "/app/data/public",
                "filename": "rd-confidential-hardware-blueprint.pdf",
                "remote_path": "/app/data/public/rd-confidential-hardware-blueprint.pdf",
                "available_files": ["rd-confidential-hardware-blueprint.pdf"],
            },
        ]
        timer = threading.Timer(0.08, lambda: common.request_stop(None, None))
        timer.start()
        started = time.monotonic()
        try:
            with patch("ssh_chain.socket.create_connection", return_value=fake_sock), \
                    patch("ssh_chain.connect", return_value=client), \
                    patch("ssh_chain.remote_json", side_effect=remote_responses), \
                    patch("ssh_chain.event"):
                with self.assertRaises(common.Cancelled):
                    ssh_chain.execute(cfg)
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - started, 2.0)
        sftp.close.assert_called_once()
        client.close.assert_called_once()

    def test_wait_stop_wakes_immediately_and_port_bounds_validated(self):
        timer = threading.Timer(0.05, lambda: common.request_stop(None, None))
        timer.start()
        started = time.monotonic()
        try:
            with self.assertRaises(common.Cancelled):
                common.wait_stop(5.0)
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - started, 0.5)

        for bad_port in (0, -1, 65536, True, "8000", None):
            with self.assertRaises(ValueError):
                common.validate_port(bad_port, "http_port")

    def test_connect_uses_auto_add_policy_when_known_hosts_omitted(self):
        fake_paramiko = MagicMock()
        fake_client = MagicMock()
        fake_paramiko.SSHClient.return_value = fake_client
        key_path = Path(__file__).resolve()
        cfg = {
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"username": "lab", "known_hosts": "", "key_file": str(key_path)},
        }
        with patch.dict(sys.modules, {"paramiko": fake_paramiko}):
            out = common.connect(cfg, cancellable=False)
        self.assertIs(out, fake_client)
        fake_client.load_host_keys.assert_not_called()
        fake_client.set_missing_host_key_policy.assert_called_once_with(fake_paramiko.AutoAddPolicy.return_value)
        fake_client.connect.assert_called_once()

    def test_s1_plant_backdoor_mode_records_3b_stage_and_closes_channel(self):
        client = MagicMock()
        transport = MagicMock()
        transport.remote_version = "SSH-2.0-OpenSSH_9.6"
        client.get_transport.return_value = transport
        sftp = MagicMock()
        sftp.open.return_value.__enter__.return_value.read.return_value = b"blueprint-bytes"
        client.open_sftp.return_value = sftp
        bd_in = MagicMock()
        bd_out = MagicMock()
        client.exec_command.return_value = (bd_in, bd_out, MagicMock())
        fake_sock = MagicMock()
        fake_sock.__enter__.return_value.recv.return_value = b"SSH-2.0-OpenSSH_9.6\r\n"

        cfg = {
            "schema_version": "1.0",
            "run_id": str(uuid.uuid4()),
            "scenario": "S1",
            "parameters": {"hold_sec": 0, "target_file": "sample_report.txt", "plant_backdoor": 1, "backdoor_port": 4444},
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"username": "lab"},
            "cleanup_pending": False,
        }
        remote_responses = [
            {"uid": 1000, "gid": 1000, "hostname": "target"},
            {
                "found": True,
                "docs_dir": "/app/data/public",
                "filename": "sample_report.txt",
                "remote_path": "/app/data/public/sample_report.txt",
                "available_files": ["sample_report.txt"],
            },
            {"planted": True, "already_present": False, "path": "/home/lab/.ssh/authorized_keys"},
        ]
        with patch("ssh_chain.socket.create_connection", return_value=fake_sock), \
                patch("ssh_chain.connect", return_value=client), \
                patch("ssh_chain.remote_json", side_effect=remote_responses), \
                patch("ssh_chain.event"):
            out = ssh_chain.execute(cfg)

        self.assertEqual(out["outcome"], "OBSERVED")
        stage_names = [s["stage"] for s in out["measurements"]["stages"]]
        self.assertIn("3B_BACKDOOR_PLANTED", stage_names)
        self.assertTrue(out["measurements"]["backdoor"]["authorized_keys_planted"])
        self.assertEqual(out["measurements"]["backdoor"]["backdoor_port"], 4444)
        client.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
