"""Unit tests for F3-T2 Target Defense Control Agent (defense_agent.py)."""

import json
import threading
import unittest
import urllib.error
import urllib.request

import defense_agent as agent


class TestDefenseAgent(unittest.TestCase):
    def setUp(self):
        self.controller = agent.IptablesDefenseController(
            iface="eth0",
            target_port=18000,
            client_ip="192.168.1.103",
            whitelist_ips=["127.0.0.1", "192.168.1.103"],
            dry_run=True,
        )
        self.server = agent.create_defense_server("127.0.0.1", 0, self.controller)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers={"Content-Type": "application/json"},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                return err.code, json.loads(err.read().decode("utf-8"))
            finally:
                err.close()

    def test_health_and_whitelist_protection(self):
        code, health = self._req("GET", "/health")
        self.assertEqual(code, 200)
        self.assertEqual(health["service"], "target-defense-agent")
        self.assertTrue(health["dry_run"])

        # Từ chối chặn IP Monitor nằm trong whitelist
        code_wl, body_wl = self._req("POST", "/api/blocklist/block", {"ip": "192.168.1.103"})
        self.assertEqual(code_wl, 400)
        self.assertFalse(body_wl["success"])

    def test_dynamic_block_unblock_and_reset(self):
        code, res = self._req(
            "POST",
            "/api/blocklist/block",
            {"ip": "192.168.1.102", "reason": "SYN Flood", "source": "AUTO_RULE", "rule_id": "L1-SYN-001"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(res["entry"]["ip"], "192.168.1.102")
        self.assertTrue(
            any(
                cmd == ["iptables", "-I", agent.CHAIN_DYNAMIC_BLOCK, "1", "-s", "192.168.1.102", "-j", "DROP"]
                for cmd in self.controller.executed_commands
            )
        )

        # Kiểm tra GET /api/blocklist
        code_l, bl = self._req("GET", "/api/blocklist")
        self.assertEqual(code_l, 200)
        self.assertEqual(bl["count"], 1)

        # Gỡ chặn IP
        code_u, unb = self._req("POST", "/api/blocklist/unblock", {"ip": "192.168.1.102"})
        self.assertEqual(code_u, 200)
        self.assertTrue(unb["removed"])

        # Bật L1/L2 rồi gọi POST /api/reset -> dọn sạch trong < 3s
        self._req("POST", "/api/defense/l1", {"enabled": True})
        self._req("POST", "/api/defense/l2", {"enabled": True})
        self._req("POST", "/api/blocklist/block", {"ip": "192.168.1.200"})

        code_r, reset = self._req("POST", "/api/reset", {})
        self.assertEqual(code_r, 200)
        self.assertTrue(reset["reset_summary"]["within_3s_sla"])
        self.assertEqual(reset["reset_summary"]["cleared_blocklist_count"], 1)
        self.assertFalse(self.controller.l1_active)
        self.assertFalse(self.controller.l2_active)


if __name__ == "__main__":
    unittest.main()
