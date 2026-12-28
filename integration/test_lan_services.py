import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from lan_defense import Firewall
from lan_packets import capture_filter, event, publish, SNAPLEN
from lan_scope import Scope
from lan_status import os_checks
from reset_network_os import reset_lan

LAB = Scope("192.168.9.10", "192.168.9.20", "192.168.9.30")
HEADER = Mock()
HEADER.getlen.return_value = 72
HEADER.getts.return_value = (1760000000, 750000)


def tcp(flags, port=18000, length=52):
    frame = bytearray(SNAPLEN)
    frame[12:15] = b"\x08\x00\x45"
    frame[16:18] = length.to_bytes(2, "big")
    frame[23] = 6
    frame[26:34] = socket.inet_aton(LAB.peer) + socket.inet_aton(LAB.target)
    frame[34:38] = struct.pack("!HH", 43210, port)
    frame[46:48] = bytes([80, flags])
    return frame


class Packets(unittest.TestCase):
    def test_minimal_header_never_exports_data(self):
        for flags, port, protocol in ((2, 18000, "TCP"), (20, 22, "TCP"), (16, 22, "SSH"), (24, 18000, "HTTP")):
            row = event(LAB, "lab0", HEADER, tcp(flags, port) + b"TEST_PRIVATE_DATA")
            self.assertEqual(row["protocol"], protocol)
            self.assertEqual(row["verdict"], "OBSERVED")
            self.assertNotIn("TEST_PRIVATE_DATA", json.dumps(row))
            self.assertTrue(set(row).isdisjoint({"payload_preview", "http_path", "http_method"}))
            self.assertIn(LAB.target, row["wireshark_filter"])
        self.assertEqual(event(LAB, "lab0", HEADER, tcp(20))["tcp_flags"], ["RST", "ACK"])

    def test_other_services_peers_ack_only_and_truncation(self):
        other = tcp(2)
        other[26:30] = socket.inet_aton(LAB.monitor)
        for packet in (other, tcp(2, 4000), tcp(16, length=40), tcp(2)[:47], b""):
            self.assertIsNone(event(LAB, "lab0", HEADER, packet))

    def test_arp_must_be_directed_to_target(self):
        packet = bytearray(42)
        packet[12:22] = bytes.fromhex("0806 0001 0800 0604 0002")
        packet[28:32] = socket.inet_aton(LAB.peer)
        packet[38:42] = socket.inet_aton(LAB.target)
        self.assertEqual(event(LAB, "eth0", HEADER, packet)["arp_opcode"], "REPLY")
        packet[38:42] = socket.inet_aton(LAB.monitor)
        self.assertIsNone(event(LAB, "eth0", HEADER, packet))

    def test_monitor_arp_preserves_claimed_ip_and_sender_mac(self):
        packet = bytearray(42)
        packet[12:22] = bytes.fromhex("0806 0001 0800 0604 0002")
        packet[22:28] = bytes.fromhex("020000000020")
        packet[28:32] = socket.inet_aton(LAB.monitor)
        packet[38:42] = socket.inet_aton(LAB.target)
        row = event(LAB, "eth0", HEADER, packet)
        self.assertEqual(row["src_ip"], LAB.monitor)
        self.assertEqual(row["src_mac"], "02:00:00:00:00:20")
        self.assertIn(f"arp.src.proto_ipv4 == {LAB.monitor}", row["wireshark_filter"])
        self.assertIn(f"arp src host {LAB.monitor}", capture_filter(LAB))
        packet[28:32] = socket.inet_aton("192.168.9.1")
        self.assertIsNone(event(LAB, "eth0", HEADER, packet))

    def test_docker_client_can_differ_from_monitor(self):
        packet = bytearray(42)
        packet[12:22] = bytes.fromhex("0806 0001 0800 0604 0002")
        packet[28:32] = socket.inet_aton('192.168.9.40')
        packet[38:42] = socket.inet_aton(LAB.target)
        self.assertIsNone(event(LAB, 'eth0', HEADER, packet))
        self.assertEqual(event(LAB, 'eth0', HEADER, packet, arp_client_ip='192.168.9.40')['src_ip'], '192.168.9.40')
        self.assertIn('arp src host 192.168.9.40', capture_filter(LAB, arp_client_ip='192.168.9.40'))

    def test_arp_separates_eth_src_from_hwsrc_and_captures_outgoing_request(self):
        reply = bytearray(42)
        reply[6:12] = bytes.fromhex("020000000020")  # eth_src = attacker
        reply[12:22] = bytes.fromhex("0806 0001 0800 0604 0002")
        reply[22:28] = bytes.fromhex("020000000030")  # arp_hwsrc = monitor
        reply[28:32] = socket.inet_aton(LAB.monitor)
        reply[38:42] = socket.inet_aton(LAB.target)
        row = event(LAB, "eth0", HEADER, reply)
        self.assertEqual(row["src_mac"], "02:00:00:00:00:30")
        self.assertEqual(row["metadata"]["eth_src"], "02:00:00:00:00:20")
        self.assertTrue(row["metadata"]["eth_arp_mismatch"])
        self.assertFalse(row["metadata"]["from_local_server"])

        req = bytearray(42)
        req[6:12] = bytes.fromhex("020000000010")
        req[12:22] = bytes.fromhex("0806 0001 0800 0604 0001")
        req[22:28] = bytes.fromhex("020000000010")
        req[28:32] = socket.inet_aton(LAB.target)
        req[38:42] = socket.inet_aton(LAB.monitor)
        req_row = event(LAB, "eth0", HEADER, req)
        self.assertEqual(req_row["arp_opcode"], "REQUEST")
        self.assertTrue(req_row["metadata"]["from_local_server"])

    @patch("lan_packets.http.client.HTTPConnection")
    def test_server_accepting_only_part_is_not_success(self, connection):
        response = connection.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"success":true,"ingested_count":1}'
        with self.assertRaises(RuntimeError):
            publish(LAB, [{}, {}])
        connection.return_value.close.assert_called_once()


class Defense(unittest.TestCase):
    def setUp(self):
        self.fw = Firewall(LAB, "lab0", "02:00:00:00:00:30")
        self.body = dict(schema_version="2.0", action="BLOCK", source="AUTO_RULE",
                         enforcement="BOTH", ip=LAB.peer)

    def test_shields_reject_invalid_body(self):
        for name in ("l1", "l2"):
            for body in ({}, {"enabled": 1}, {"enabled": "false"}, {"enabled": True, "pid": 1}):
                status, _ = self.fw.dispatch("POST", "/api/defense/" + name, body)
                self.assertEqual(status, 400)

    def test_syn_filter_rolled_back_if_binding_fails(self):
        with patch.object(self.fw, "installed", return_value=False), patch.object(self.fw, "change") as change, \
                patch.object(self.fw, "binding", side_effect=RuntimeError("wrong MAC")):
            with self.assertRaises(RuntimeError):
                self.fw.network_shield(True)
        self.assertEqual([call.args for call in change.call_args_list], [("syn", True), ("syn", False)])

    def test_no_full_l1_claim_without_mac(self):
        with self.assertRaises(RuntimeError):
            Firewall(LAB, "lab0").network_shield(True)

    @patch("lan_limits.resource.prlimit")
    @patch("lan_limits.start_time", return_value="new")
    def test_reset_does_not_write_to_reused_pid(self, start, prlimit):
        self.fw.limits.saved = ((42, "old"), (4096, 4096), (1024, 4096))
        self.fw.limits.apply(False)
        prlimit.assert_not_called()
        self.assertIsNone(self.fw.limits.saved)

    @patch("lan_limits.target", return_value=(42, "same"))
    @patch("lan_limits.start_time", return_value="same")
    @patch("lan_limits.resource.prlimit", return_value=(512, 4096))
    def test_reset_preserves_admin_limit_changes(self, prlimit, start, target):
        self.fw.limits.saved = ((42, "same"), (4096, 4096), (1024, 4096))
        with self.assertRaises(RuntimeError):
            self.fw.limits.apply(False)
        self.assertEqual(len(prlimit.call_args.args), 2)

    @patch("lan_limits.target", return_value=(42, "same"))
    @patch("lan_limits.resource.prlimit", return_value=(512, 4096))
    @patch("lan_limits.Path.read_text", return_value="1")
    def test_never_relax_a_stricter_limit(self, read, prlimit, target):
        result = self.fw.limits.apply(True)
        self.assertEqual(result["soft_nofile"], 512)
        self.assertTrue(all(len(call.args) == 2 for call in prlimit.call_args_list))

    def test_rejects_non_lan_addresses_and_collisions(self):
        for peer in ("127.0.0.1", LAB.target, LAB.monitor, "8.8.8.8", "192.168.9.20/24"):
            with self.assertRaises(ValueError):
                Scope(LAB.target, peer, LAB.monitor)

    @patch("lan_scope.monitor_request")
    def test_whitelist_protected_even_after_config_change(self, request):
        request.return_value = LAB.target, {"endpoints": dict(target_ip=LAB.target, attacker_ip=LAB.peer,
                                                              monitor_ip=LAB.monitor, whitelist_ips=[LAB.monitor, LAB.peer])}
        with self.assertRaises(ValueError):
            self.fw.dispatch("POST", "/api/blocklist/block", self.body)

    @patch("lan_defense.command")
    def test_closed_api_rejects_wrong_role_or_action(self, command):
        for patch_body in ({"ip": LAB.monitor}, {"ip": LAB.target}, {"ip": "192.168.9.100"},
                           {"action": "UNBLOCK"}, {"source": "OTHER"}, {"enforcement": "L3_APP_BAN"}):
            code, result = self.fw.dispatch("POST", "/api/blocklist/block", {**self.body, **patch_body})
            self.assertIn(code, (400, 403))
            self.assertFalse(result["success"])
        command.assert_not_called()

    @patch("lan_defense.command")
    def test_idempotent_and_no_blind_success(self, command):
        with patch.object(self.fw, "installed", return_value=True):
            self.assertTrue(self.fw.change("ban", True))
            command.assert_not_called()
            with self.assertRaises(RuntimeError):
                self.fw.change("ban", False)
            self.assertEqual(command.call_args.args[:3], ("iptables", "-D", "INPUT"))
            self.assertIn("pbl4-tv2-ban", command.call_args.args)

    @patch("lan_defense.command")
    def test_installed_handles_iptables_nft_missing_rule_messages(self, command):
        for stderr in (
            "iptables: Bad rule (does a matching rule exist in that chain?).\n",
            "iptables v1.8.10 (nf_tables):  RULE_CHECK failed (No such file or directory): rule in chain INPUT\n",
            "iptables: No chain/target/match by that name.\n",
        ):
            command.return_value = subprocess.CompletedProcess(["iptables"], 1, "", stderr)
            self.assertFalse(self.fw.installed("ban"))

        command.return_value = subprocess.CompletedProcess(["iptables"], 4, "", "Permission denied")
        with self.assertRaises(subprocess.CalledProcessError):
            self.fw.installed("ban")

    @patch("lan_defense.command")
    def test_change_false_removes_duplicate_rules(self, command):
        with patch.object(self.fw, "installed", side_effect=[True, True, False, False]):
            self.assertFalse(self.fw.change("ban", False))
        self.assertEqual(command.call_count, 2)

    @patch("lan_defense.command")
    def test_preexisting_arp_not_owned_and_wrong_mac_untouched(self, command):
        with patch.object(self.fw, "neighbor", return_value={"lladdr": self.fw.mac, "state": ["PERMANENT"]}):
            self.fw.binding(True)
            self.assertFalse(self.fw.pinned)
        self.fw.mac_verified = False
        with patch.object(self.fw, "neighbor", return_value={"lladdr": "00:00:00:00:00:01"}):
            with self.assertRaises(RuntimeError):
                self.fw.binding(True)
        command.assert_not_called()

    @patch('lan_defense.command')
    def test_l1_can_repair_dynamic_poison_using_previously_verified_baseline(self, command):
        self.fw.mac_verified = True
        with patch.object(self.fw, 'neighbor', side_effect=[
                {'lladdr': '02:00:00:00:00:20', 'state': ['REACHABLE']},
                {'lladdr': self.fw.mac, 'state': ['PERMANENT']} ]):
            self.fw.binding(True)
        self.assertTrue(self.fw.pinned)
        self.assertIn(self.fw.mac, command.call_args.args)
        self.assertIn('permanent', command.call_args.args)

    @patch('lan_defense.command')
    def test_internal_arp_event_auto_pins_with_lease_and_reconciles_crash(self, command):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "leases.json"
            fw = Firewall(
                LAB, "lab0", "02:00:00:00:00:30",
                arp_mode="v3", lease_ttl_sec=15.0, auto_protect=True, state_file=str(state_file),
            )
            with patch.object(fw, "neighbor", return_value={"lladdr": "02:00:00:00:00:30", "state": ["REACHABLE"]}):
                fw.reconcile_startup()
            self.assertTrue(fw.mac_verified)
            self.assertEqual(fw.arp_engine.fsm_state, "VERIFIED")

            with patch.object(fw, "neighbor", return_value={"lladdr": "02:00:00:00:00:30", "state": ["PERMANENT"]}):
                code, res = fw.dispatch("POST", "/api/internal/arp-event", {
                    "arp_opcode": "REPLY",
                    "src_ip": LAB.monitor,
                    "dst_ip": LAB.target,
                    "src_mac": "02:00:00:00:00:20",
                    "eth_src": "02:00:00:00:00:20",
                })
            self.assertEqual(code, 200)
            self.assertEqual(res["action"], "PIN_PERMANENT")
            self.assertEqual(res["arp_defense"]["fsm_state"], "PROTECTED")
            self.assertEqual(res["arp_defense"]["ownership"], "AGENT_LEASE")
            self.assertTrue(state_file.exists())

            # Simulate restart after crash while lease is still active
            fw2 = Firewall(
                LAB, "lab0", "02:00:00:00:00:30",
                arp_mode="v3", lease_ttl_sec=15.0, auto_protect=True, state_file=str(state_file),
            )
            with patch.object(fw2, "neighbor", return_value={"lladdr": "02:00:00:00:00:30", "state": ["PERMANENT"]}):
                snap = fw2.reconcile_startup()
            self.assertTrue(fw2.pinned)
            self.assertEqual(snap["fsm_state"], "PROTECTED")
            self.assertEqual(snap["ownership"], "AGENT_LEASE")

    @patch('lan_defense.command')
    def test_default_mode_does_not_silently_auto_pin_when_l1_is_off(self, command):
        fw = Firewall(LAB, "lab0", "02:00:00:00:00:30", arp_mode="v3")
        with patch.object(fw, "neighbor", return_value={"lladdr": "02:00:00:00:00:30", "state": ["REACHABLE"]}):
            fw.reconcile_startup()
        code, res = fw.dispatch("POST", "/api/internal/arp-event", {
            "arp_opcode": "REPLY",
            "src_ip": LAB.monitor,
            "dst_ip": LAB.target,
            "src_mac": "02:00:00:00:00:20",
            "eth_src": "02:00:00:00:00:20",
        })
        self.assertEqual(code, 200)
        self.assertEqual(res["action"], "ALERT_ONLY")
        self.assertEqual(res["arp_defense"]["fsm_state"], "CONFLICT")
        self.assertEqual(res["arp_defense"]["client_risk"], "POSSIBLE_MITM")
        self.assertFalse(fw.pinned)
        command.assert_not_called()

    def test_reset_checks_every_resource_on_partial_failure(self):
        with patch.object(self.fw, "change", side_effect=[subprocess.TimeoutExpired("test", 1), False]) as change:
            result = self.fw.reset()
        self.assertFalse(result["success"])
        self.assertEqual(result["failed"], ["ban"])
        self.assertEqual(change.call_count, 2)

    def test_l2_does_not_assume_docker_profile(self):
        app = dict(nologin=True, nofile=["1024", "1024"],
                   cgroup={"cpu.max": "100000 100000", "pids.max": "128", "memory.max": "536870912"})
        self.assertTrue(all(os_checks([app], 1).values()))
        self.assertFalse(os_checks([], 1)["cgroup"])
        self.assertFalse(os_checks([dict(app, nologin=False)], 1)["nologin"])

    @patch("reset_network_os.lan_request")
    def test_reset_requires_verified_agents(self, request):
        request.side_effect = [dict(service="attacker", execution_mode="real", status="ok"), {"success": True},
                               dict(service="attacker", execution_mode="real", status="ok"),
                               {"scope": "target-tv2"},
                               {"success": True, "scope": "target-tv2"},
                               dict(success=True, blocked=False, syn_filter=False, managed_arp=True)]
        result = reset_lan(LAB.target, LAB.peer)
        self.assertTrue(result["attacker"])
        self.assertFalse(result["success"])

    @patch("reset_network_os.lan_request", return_value={"status": "ok"})
    @patch("reset_network_os.print")
    def test_unknown_services_get_no_reset_command(self, output, request):
        self.assertFalse(reset_lan(LAB.target, LAB.peer)["success"])
        self.assertEqual([call.args[2] for call in request.call_args_list], ["/health", "/health"])
