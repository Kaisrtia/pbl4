"""Unit tests for F2-T2 Live Packet Sniffer Agent (packet_sniffer.py)."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import unittest

import packet_sniffer as sniffer


class TestPacketSniffer(unittest.TestCase):
    def test_extract_http_request_and_body(self):
        raw = (
            b"POST /api/auth/login HTTP/1.1\r\n"
            b"Host: 192.168.1.101:18000\r\n"
            b"Content-Type: application/json\r\n\r\n"
            b'{"username":"admin\' --","password":"x"}'
        )
        method, path, preview = sniffer.extract_http_request(raw)
        self.assertEqual(method, "POST")
        self.assertEqual(path, "/api/auth/login")
        self.assertIn("admin' --", preview)

    def test_parse_tcpdump_tcp_syn_and_rst(self):
        syn_line = "20:10:01.123456 IP 192.168.1.102.51234 > 192.168.1.101.18000: Flags [S], seq 100, win 64240, length 0"
        pkt = sniffer.parse_tcpdump_line(syn_line, iface="wlan0", target_port=18000)
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt["schema_version"], "2.0")
        self.assertEqual(pkt["protocol"], "TCP")
        self.assertEqual(pkt["osi_layer"], 4)
        self.assertEqual(pkt["tcp_flags"], ["SYN"])
        self.assertIn("tcp.flags.syn == 1", pkt["wireshark_filter"])

        rst_line = "20:10:02.000000 IP 192.168.1.102.51234 > 192.168.1.101.18000: Flags [R], seq 200, length 0"
        rst_pkt = sniffer.parse_tcpdump_line(rst_line, iface="wlan0", target_port=18000)
        self.assertIsNotNone(rst_pkt)
        assert rst_pkt is not None
        self.assertEqual(rst_pkt["tcp_flags"], ["RST"])
        self.assertIn("tcp.flags.reset == 1", rst_pkt["wireshark_filter"])

    def test_parse_tcpdump_arp_reply_flags_attacker(self):
        arp_line = "20:10:05.000000 ARP, Reply 192.168.1.102 is-at aa:bb:cc:dd:ee:ff, length 46"
        pkt = sniffer.parse_tcpdump_line(arp_line, iface="eth0", attacker_ip="192.168.1.102")
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt["protocol"], "ARP")
        self.assertEqual(pkt["osi_layer"], 2)
        self.assertEqual(pkt["arp_opcode"], "REPLY")
        self.assertEqual(pkt["verdict"], "FLAGGED")
        self.assertIn("arp.opcode == 2", pkt["wireshark_filter"])

    def test_packet_batch_sender_delivers_json_schema_v2(self):
        received: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                received.append(body)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"success":true}')

            def log_message(self, *_args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            sender = sniffer.PacketBatchSender(f"http://127.0.0.1:{port}/api/telemetry/packets", batch_size=2)
            sender.enqueue(
                sniffer.build_packet_event(
                    iface="eth0",
                    osi_layer=4,
                    protocol="TCP",
                    src_ip="192.168.1.102",
                    src_port=44444,
                    dst_ip="192.168.1.101",
                    dst_port=18000,
                    length_bytes=60,
                    tcp_flags=["SYN"],
                )
            )
            sender.enqueue(
                sniffer.build_packet_event(
                    iface="eth0",
                    osi_layer=7,
                    protocol="HTTP",
                    src_ip="192.168.1.102",
                    dst_ip="192.168.1.101",
                    dst_port=18000,
                    length_bytes=210,
                    http_method="POST",
                    http_path="/api/auth/login",
                )
            )
            self.assertEqual(sender.sent_batches, 1)
            self.assertEqual(sender.sent_packets, 2)
            self.assertEqual(len(received), 1)
            self.assertEqual(len(received[0]["packets"]), 2)
            self.assertEqual(received[0]["packets"][0]["schema_version"], "2.0")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
