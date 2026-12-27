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

    def test_s1_connects_holds_and_closes_cleanly(self):
        client = MagicMock()
        transport = MagicMock()
        transport.remote_version = "SSH-2.0-OpenSSH_9.6"
        client.get_transport.return_value = transport
        fake_sock = MagicMock()
        fake_sock.__enter__.return_value.recv.return_value = b"SSH-2.0-OpenSSH_9.6\r\n"

        cfg = {
            "schema_version": "1.0",
            "run_id": str(uuid.uuid4()),
            "scenario": "S1",
            "parameters": {"hold_sec": 0},
            "target": {"ip": "127.0.0.1", "ssh_port": 22},
            "ssh": {"username": "lab"},
            "cleanup_pending": False,
        }

        with patch("ssh_chain.socket.create_connection", return_value=fake_sock), \
                patch("ssh_chain.connect", return_value=client), \
                patch("ssh_chain.remote_json", return_value={"uid": 1000, "gid": 1000, "hostname": "target"}), \
                patch("ssh_chain.event"):
            out = ssh_chain.execute(cfg)

        self.assertEqual(out["outcome"], "OBSERVED")
        self.assertEqual(out["cleanup_pending"], False)
        self.assertEqual(len(out["measurements"]["stages"]), 2)
        client.close.assert_called_once()

    def test_s1_hold_sec_is_cancellable_and_closes_client(self):
        client = MagicMock()
        transport = MagicMock()
        transport.remote_version = "SSH-2.0-OpenSSH_9.6"
        client.get_transport.return_value = transport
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
        timer = threading.Timer(0.08, lambda: common.request_stop(None, None))
        timer.start()
        started = time.monotonic()
        try:
            with patch("ssh_chain.socket.create_connection", return_value=fake_sock), \
                    patch("ssh_chain.connect", return_value=client), \
                    patch("ssh_chain.remote_json", return_value={"uid": 1000, "gid": 1000, "hostname": "target"}), \
                    patch("ssh_chain.event"):
                with self.assertRaises(common.Cancelled):
                    ssh_chain.execute(cfg)
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - started, 2.0)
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


if __name__ == "__main__":
    unittest.main()
