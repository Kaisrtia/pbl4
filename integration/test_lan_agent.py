import json
import unittest
from unittest.mock import call, patch

import lan_agent


class NativeAgent(unittest.TestCase):
    def setUp(self):
        http = patch("http.client.HTTPConnection")
        self.addCleanup(http.stop)
        self.connect = http.start()
        self.connection = self.connect.return_value
        self.connection.sock.getsockname.return_value = ("192.0.2.10", 50000)
        self.response = self.connection.getresponse.return_value
        self.response.status = 200
        self.monitor = ("192.0.2.30", 14000)
        output = patch("lan_agent.print")
        self.addCleanup(output.stop)
        output.start()

    def configure(self, **endpoints):
        config = {"schema_version": "2.0", "deployment_mode": "lan-3-machines", "endpoints": endpoints}
        self.response.read.return_value = json.dumps({"success": True, "lan_config": config}).encode()

    @patch("lan_agent.collect")
    def test_refreshes_monitor_config_and_posts_only_on_matching_target(self, collect):
        self.configure(target_ip="192.0.2.10", client_ip="192.0.2.30")
        collect.return_value = ({"timestamp": "now", "metrics": {"process_count": 1}}, (400, 200))
        self.assertEqual(lan_agent.send_sample(*self.monitor, None), ((400, 200), {"process_count": 1}))
        self.assertEqual(collect.call_args.args[:3], ("target-server", "192.0.2.30", "192.0.2.10"))
        self.assertEqual(self.connect.call_args.args, self.monitor)
        self.assertEqual(self.connection.request.call_args.args[:2], ("POST", "/api/telemetry/host"))
        self.configure(target_ip="192.0.2.20", client_ip="192.0.2.30")
        with self.assertRaises(ValueError):
            lan_agent.send_sample(*self.monitor, (400, 200))
        self.assertEqual(collect.call_count, 1)
        self.assertEqual(self.connection.request.call_args.args, ("GET", "/api/lan/config"))

    def test_polling_recovers_after_monitor_failure(self):
        with (patch("sys.argv", ["lan_agent.py", "--godview-ip", self.monitor[0]]),
              patch("lan_agent.signal.signal"), patch("lan_agent.threading.Event") as event,
              patch("lan_agent.time.monotonic", return_value=10),
              patch("lan_agent.send_sample", side_effect=[
                  ConnectionRefusedError(), ((400, 200), {"tcp_syn_recv": 1})])):
            stop = event.return_value
            stop.is_set.side_effect = [False, False, True]
            self.assertEqual(lan_agent.main(), 0)
            self.assertEqual(stop.wait.call_args_list, [call(5), call(0.5)])

    def test_unavailable_monitor_and_wrong_schema(self):
        self.response.status = 503
        with self.assertRaisesRegex(RuntimeError, "503"):
            lan_agent.send_sample(*self.monitor, None)
        self.response.status = 200
        self.response.read.return_value = b'{"success":true,"lan_config":{"schema_version":"1.0"}}'
        with self.assertRaises(ValueError):
            lan_agent.send_sample(*self.monitor, None)
        self.assertEqual(self.connection.close.call_count, 2)

    def test_online_app_does_not_hide_missing_telemetry(self):
        machines = {role: {"ip": f"192.0.2.{index}", "status": "ONLINE", "services": []}
                    for index, role in enumerate(("target", "attacker", "monitor"), 1)}
        agent = {"name": "Host Telemetry Agent", "status": "UNKNOWN"}
        machines["target"]["services"].append(agent)
        heartbeat = {"schema_version": "2.0", "deployment_mode": "lan-3-machines", "machines": machines}
        for status, panel, expected in [("UNKNOWN", "ONLINE", False), ("ONLINE", "ONLINE", True),
                                        ("ONLINE", "OFFLINE", False)]:
            agent["status"] = status
            machines["attacker"]["status"] = panel
            self.response.read.return_value = json.dumps({"success": True, "heartbeat": heartbeat}).encode()
            self.assertEqual(lan_agent.check_lan(*self.monitor), expected)
            self.assertEqual(self.connection.request.call_args.args, ("POST", "/api/lan/probe"))
