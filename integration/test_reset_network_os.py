from contextlib import redirect_stdout
from io import StringIO
import subprocess
import unittest
from unittest.mock import patch

import reset_network_os


class NetworkOsReset(unittest.TestCase):
    def test_deadline_and_scope(self):
        compose = ["docker", "compose", "-f", "compose.integration.yaml"]
        for elapsed, verdict in [(3.0, "PASS"), (3.001, "MISSED")]:
            with self.subTest(elapsed=elapsed), patch.object(reset_network_os.subprocess, "run") as run:
                output = StringIO()
                with patch.object(reset_network_os.time, "monotonic", side_effect=[0, elapsed]), redirect_stdout(output):
                    self.assertEqual(reset_network_os.reset(compose), elapsed)
                run.assert_called_once_with([*compose, "up", "-d", "--no-deps", "--force-recreate",
                                             "--wait", "--wait-timeout", "120", "target", "client"], check=True, env=None)
                self.assertEqual(output.getvalue().splitlines()[-1], f"W6 three-second deadline: {verdict}")

    def test_compose_failure_cannot_report_healthy(self):
        output = StringIO()
        failure = subprocess.CalledProcessError(1, "docker compose")
        with patch.object(reset_network_os.subprocess, "run", side_effect=failure), redirect_stdout(output):
            with self.assertRaises(subprocess.CalledProcessError):
                reset_network_os.reset(["docker", "compose"])
        self.assertEqual(output.getvalue(), "")

    def test_deadline_and_independent_peer_evidence(self):
        both = {"client": "MATCH", "target": "MATCH"}
        for elapsed, caches, expected in [
            (3.0, both, 0), (3.001, both, 1),
            (1.0, {**both, "target": "MISMATCH"}, 1),
            (1.0, {**both, "client": "UNKNOWN"}, 2), (1.0, {}, 2),
        ]:
            with self.subTest(elapsed=elapsed, caches=caches):
                self.assertEqual(reset_network_os.reset_result(elapsed, caches), expected)

    def test_native_lan_reset_meets_3s_sla(self):
        output = StringIO()
        with patch.object(reset_network_os.time, "monotonic", side_effect=[0.0, 0.42]), redirect_stdout(output):
            res = reset_network_os.reset_native_lan(
                iface="wlan0",
                target_port=18000,
                client_ip="192.168.1.103",
                dry_run=True,
            )
        self.assertTrue(res["within_3s_sla"])
        self.assertEqual(res["mode"], "native-lan")
        self.assertGreaterEqual(res["commands_count"], 5)
        self.assertIn("F4 three-second deadline: PASS", output.getvalue())
