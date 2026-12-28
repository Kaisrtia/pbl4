import importlib.util
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import arp_spoof as arp
import common


class ForwardingTests(unittest.TestCase):
    def test_round_trip_and_partial_setup_failure_restore_original_settings(self):
        for initial in ('0', '1'):
            for fail_at in (None, 0, 2, 3):
                with self.subTest(initial=initial, fail_at=fail_at), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / 'ip_forward').write_text(initial)
                    for iface in ('all', 'default', 'eth0', 'other0'):
                        directory = root / 'conf' / iface
                        directory.mkdir(parents=True)
                        for key, value in (('forwarding', initial), ('accept_redirects', '1'), ('send_redirects', '1')):
                            (directory / key).write_text(value)
                    before = {str(p): p.read_text().strip() for p in root.rglob('*') if p.is_file()}
                    with patch.object(arp, 'SYSCTL', root), patch.object(arp, 'command') as command:
                        forwarding = arp.Forwarding('eth0', '192.168.1.10', '192.168.1.30', '02:00:00:00:00:10', '02:00:00:00:00:30', 'test')
                        calls = []
                        def invoke(*args):
                            calls.append(args)
                            if len(calls) - 1 == fail_at:
                                raise PermissionError()
                            return Mock()
                        command.side_effect = invoke
                        if fail_at is not None:
                            with self.assertRaises(PermissionError):
                                forwarding.enable()
                        else:
                            forwarding.enable()
                            self.assertEqual((root / 'ip_forward').read_text().strip(), '1')
                            self.assertEqual((root / 'conf/eth0/send_redirects').read_text().strip(), '0')
                            self.assertEqual((root / 'conf/other0/forwarding').read_text().strip(), initial)
                        self.assertEqual(forwarding.restore(), [])
                        inserted = [c[c.index('1') + 1:] for c in calls if '-I' in c]
                        deleted = [c[c.index('FORWARD') + 1:] for c in calls if '-D' in c]
                        self.assertEqual(deleted, list(reversed(inserted)))
                        if fail_at is None:
                            self.assertEqual(len(inserted), 2)
                            for rule, src, dst, mac in zip(inserted,
                                    ('192.168.1.10', '192.168.1.30'),
                                    ('192.168.1.30', '192.168.1.10'),
                                    ('02:00:00:00:00:10', '02:00:00:00:00:30')):
                                self.assertEqual(rule[rule.index('-s') + 1], src)
                                self.assertEqual(rule[rule.index('-d') + 1], dst)
                                self.assertEqual(rule[rule.index('--mac-source') + 1], mac)
                    self.assertEqual(before, {str(p): p.read_text().strip() for p in root.rglob('*') if p.is_file()})

    def test_rejects_invalid_addresses_and_limits(self):
        for address in ('8.8.8.8', '127.0.0.1', '', '224.0.0.1'):
            with self.assertRaises(ValueError):
                arp.private_ip(address)
        for address in ('ff:ff:ff:ff:ff:ff', '00:00:00:00:00:00', 'bad'):
            with self.assertRaises(ValueError):
                arp.mac(address)
        for params in ({'duration_sec': True}, {'duration_sec': 16}, {'interval_sec': 0}, {'observe': 2}):
            with self.assertRaises(ValueError):
                arp.limits(params)


@unittest.skipUnless(importlib.util.find_spec('scapy'), 'Scapy packet tests require attacker/requirements.txt')
class ArpTests(unittest.TestCase):
    def setUp(self):
        import scapy.all as scapy
        self.scapy = scapy
        self.config = dict(run_id=str(uuid.uuid4()), target={'ip': '192.168.1.10'},
                           arp={'client_ip': '192.168.1.30'}, parameters={'duration_sec': 1}, cleanup_pending=False)
        common.reset_stop()

    def tearDown(self):
        common.reset_stop()

    def exercise(self, cancel=False, send_fail=False, restore_fail=False, setup_fail=False,
                 second_send_fail=False, restore_client_fail=False, cancel_between=False):
        packets = []
        def send(packet):
            packets.append(packet)
            is_restore = packet[self.scapy.ARP].hwsrc != '02:00:00:00:00:20'
            if cancel_between and len(packets) == 1:
                common.request_stop(None, None)
            if ((send_fail and len(packets) == 1) or (second_send_fail and len(packets) == 2)
                    or (restore_fail and is_restore)
                    or (restore_client_fail and is_restore and packet[self.scapy.ARP].pdst == '192.168.1.30')):
                raise OSError('send failed')
        sender = Mock()
        sender.send.side_effect = send
        with patch.object(arp, 'interface_for', return_value=('eth0', '192.168.1.20', '02:00:00:00:00:20', '192.168.1.10', '192.168.1.30')), \
                patch.object(arp, 'discover', side_effect=['02:00:00:00:00:10', '02:00:00:00:00:30']), \
                patch.object(self.scapy.conf, 'L2socket', return_value=sender), \
                patch.object(arp, 'Forwarding') as forwarding, patch.object(arp, 'event'), \
                patch.object(arp.PacketObserver, 'start', return_value=False), \
                patch.object(arp.time, 'sleep'), patch.object(arp, 'wait_stop') as wait, \
                patch.object(arp.time, 'monotonic', side_effect=[0, 0, 0, 2]):
            forwarding.return_value.restore.return_value = []
            forwarding.return_value.saved = {arp.SYSCTL / 'ip_forward': '1'}
            if cancel:
                wait.side_effect = common.Cancelled()
            if setup_fail:
                forwarding.return_value.enable.side_effect = PermissionError()
            output = arp.run(self.config, self.scapy)
            forwarding.return_value.restore.assert_called_once()
            sender.close.assert_called_once()
        return packets, output

    def test_real_packet_fields_and_cleanup_on_completion_cancel_and_send_error(self):
        for cancel, send_fail in ((False, False), (True, False), (False, True)):
            with self.subTest(cancel=cancel, send_fail=send_fail):
                packets, out = self.exercise(cancel=cancel, send_fail=send_fail)
                self.assertEqual(len(packets), 7 if send_fail else 14)
                poison_count = 1 if send_fail else 2
                for i, packet in enumerate(packets):
                    to_target = packet[self.scapy.ARP].pdst == '192.168.1.10'
                    destination_mac = '02:00:00:00:00:10' if to_target else '02:00:00:00:00:30'
                    real_mac = '02:00:00:00:00:30' if to_target else '02:00:00:00:00:10'
                    self.assertEqual(packet[self.scapy.Ether].dst, destination_mac)
                    self.assertEqual(packet[self.scapy.ARP].hwdst, destination_mac)
                    self.assertEqual(packet[self.scapy.ARP].op, 2)
                    self.assertEqual(packet[self.scapy.ARP].psrc, '192.168.1.30' if to_target else '192.168.1.10')
                    self.assertEqual(packet[self.scapy.ARP].hwsrc, '02:00:00:00:00:20' if i < poison_count else real_mac)
                self.assertFalse(out['cleanup_pending'])
                self.assertFalse(out['measurements']['target_cache_verified'])
                self.assertFalse(out['measurements']['client_cache_verified'])
                self.assertEqual(out['measurements']['restore_send_calls_by_endpoint'],
                                 {'target': 6, 'client': 0 if send_fail else 6})
                common.reset_stop()

    def test_setup_failure_never_poisons_and_restore_failure_is_reported(self):
        packets, out = self.exercise(setup_fail=True)
        self.assertEqual(packets, [])
        self.assertEqual(out['outcome'], 'INCONCLUSIVE')
        _, out = self.exercise(restore_fail=True)
        self.assertTrue(out['cleanup_pending'])
        self.assertIn('arp_restore_target', out['measurements']['cleanup_errors'])
        self.assertIn('arp_restore_client', out['measurements']['cleanup_errors'])

    def test_partial_send_and_per_endpoint_restore_failure(self):
        packets, out = self.exercise(second_send_fail=True)
        self.assertEqual(len(packets), 14)
        self.assertEqual(out['measurements']['send_calls_by_endpoint'], {'target': 1, 'client': 0})
        self.assertEqual(out['measurements']['restore_send_calls_by_endpoint'], {'target': 6, 'client': 6})
        self.assertFalse(out['cleanup_pending'])
        self.assertEqual(out['outcome'], 'INCONCLUSIVE')
        _, out = self.exercise(restore_client_fail=True)
        self.assertEqual(out['measurements']['restore_send_calls_by_endpoint'], {'target': 6, 'client': 0})
        self.assertEqual(out['measurements']['cleanup_errors'], ['arp_restore_client'])
        self.assertTrue(out['cleanup_pending'])

    def test_stop_between_endpoints_restores_only_the_attempted_side(self):
        packets, out = self.exercise(cancel_between=True)
        self.assertEqual(len(packets), 7)
        self.assertEqual(out['measurements']['restore_send_calls_by_endpoint'], {'target': 6, 'client': 0})
        self.assertEqual(out['outcome'], 'INCONCLUSIVE')
        self.assertFalse(out['cleanup_pending'])

    def test_mac_discovery_rejects_conflict_and_pinned_mismatch(self):
        s = self.scapy
        def reply(address):
            return (None, s.Ether() / s.ARP(op=2, psrc='192.168.1.10', pdst='192.168.1.20', hwsrc=address))
        for answers, expected in (([], ''), ([reply('02:00:00:00:00:10')], '02:00:00:00:00:11'),
                                  ([reply('02:00:00:00:00:10'), reply('02:00:00:00:00:11')], '')):
            with patch.object(s, 'srp', return_value=(answers, [])), self.assertRaises(common.PrerequisiteError):
                arp.discover(s, 'eth0', '192.168.1.20', '02:00:00:00:00:20', '192.168.1.10', expected)

    def test_packet_observer_captures_all_http_and_ignores_tcp_noise(self):
        s = self.scapy
        obs = arp.PacketObserver(
            s, 'eth0', '192.168.1.10', '192.168.1.30', '02:00:00:00:00:10', '02:00:00:00:00:20'
        )
        http_req = (
            s.Ether(src='02:00:00:00:00:30', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.30', dst='192.168.1.10')
            / s.TCP(sport=54321, dport=18000, flags='PA')
            / s.Raw(load=b'GET /api/products HTTP/1.1\r\nHost: 192.168.1.10:18000\r\n\r\n')
        )
        http_resp_headers = (
            s.Ether(src='02:00:00:00:00:10', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.10', dst='192.168.1.30')
            / s.TCP(sport=18000, dport=54321, flags='PA')
            / s.Raw(load=b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n')
        )
        http_resp_body = (
            s.Ether(src='02:00:00:00:00:10', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.10', dst='192.168.1.30')
            / s.TCP(sport=18000, dport=54321, flags='PA')
            / s.Raw(load=b'{"ok":true,"items":[1,2,3]}')
        )
        echoed_forward = (
            s.Ether(src='02:00:00:00:00:20', dst='02:00:00:00:00:30')
            / s.IP(src='192.168.1.10', dst='192.168.1.30')
            / s.TCP(sport=18000, dport=54321, flags='PA')
            / s.Raw(load=b'HTTP/1.1 200 OK\r\n\r\n')
        )
        tcp_ack_noise = (
            s.Ether(src='02:00:00:00:00:10', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.10', dst='192.168.1.30')
            / s.TCP(sport=18000, dport=54321, flags='A')
        )
        unrelated = (
            s.Ether(src='02:00:00:00:00:99', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.99', dst='192.168.1.30')
            / s.TCP(sport=18000, dport=54321, flags='PA')
            / s.Raw(load=b'GET /ignored HTTP/1.1\r\n\r\n')
        )
        icmp_pkt = (
            s.Ether(src='02:00:00:00:00:10', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.10', dst='192.168.1.30')
            / s.ICMP(type=0, id=7, seq=3)
        )
        tls_pkt = (
            s.Ether(src='02:00:00:00:00:30', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.30', dst='192.168.1.10')
            / s.TCP(sport=51234, dport=443, flags='PA')
            / s.Raw(load=bytes([0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00]))
        )

        for pkt in (http_req, tcp_ack_noise, echoed_forward, unrelated, icmp_pkt, tls_pkt, http_resp_headers, http_resp_body):
            obs.handle(pkt)

        batch, total = obs.drain_new()
        self.assertEqual(total, 2)
        self.assertEqual(len(batch), 2)
        self.assertEqual(batch[0]['proto'], 'HTTP')
        self.assertEqual(batch[0]['info'], 'GET /api/products HTTP/1.1')
        self.assertEqual(batch[1]['proto'], 'HTTP')
        self.assertEqual(batch[1]['info'], 'HTTP/1.1 200 OK')
        self.assertIn('{"ok":true,"items":[1,2,3]}', batch[1]['preview'])

        # Subsequent drain returns empty list
        empty_batch, _ = obs.drain_new()
        self.assertEqual(empty_batch, [])

        # Captures all HTTP packets beyond 40 without truncation
        for i in range(60):
            pkt = (
                s.Ether(src='02:00:00:00:00:10', dst='02:00:00:00:00:20')
                / s.IP(src='192.168.1.10', dst='192.168.1.30')
                / s.TCP(sport=18000, dport=54321, flags='PA')
                / s.Raw(load=f'HTTP/1.1 200 OK\r\nX-Seq: {i}\r\n\r\nok'.encode())
            )
            obs.handle(pkt)
        packets, total_after, verified = obs.snapshot()
        self.assertEqual(len(packets), 62)
        self.assertEqual(total_after, 62)
        self.assertTrue(verified)

    def test_packet_observer_keeps_large_and_multisegment_http_payloads(self):
        s = self.scapy
        obs = arp.PacketObserver(
            s, 'eth0', '192.168.1.10', '192.168.1.30', '02:00:00:00:00:10', '02:00:00:00:00:20'
        )
        part1 = b'POST /api/telemetry/packets HTTP/1.1\r\nHost: 192.168.1.30:4000\r\nContent-Type: application/json\r\n\r\n{"a":"' + (b'x' * 500)
        part2 = (b'y' * 500) + b'","tail":"end_marker"}'
        seg1 = (
            s.Ether(src='02:00:00:00:00:10', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.10', dst='192.168.1.30')
            / s.TCP(sport=48340, dport=4000, flags='PA')
            / s.Raw(load=part1)
        )
        seg2 = (
            s.Ether(src='02:00:00:00:00:10', dst='02:00:00:00:00:20')
            / s.IP(src='192.168.1.10', dst='192.168.1.30')
            / s.TCP(sport=48340, dport=4000, flags='PA')
            / s.Raw(load=part2)
        )
        obs.handle(seg1)
        obs.handle(seg2)
        batch, total = obs.drain_new()
        self.assertEqual(total, 1)
        self.assertEqual(len(batch), 1)
        self.assertIn('"tail":"end_marker"}', batch[0]['preview'])
        self.assertFalse(batch[0]['preview'].endswith('…'))
