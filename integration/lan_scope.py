"""Pinned addresses for the two defensive services on the Linux Target."""
import argparse
from dataclasses import dataclass
import ipaddress
import json
import subprocess

from lan_agent import monitor_request

LAN = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def private_ip(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in subnet for subnet in LAN):
        raise ValueError("Cần IPv4 mạng LAN riêng")
    return str(address)


@dataclass(frozen=True)
class Scope:
    target: str
    peer: str
    monitor: str
    port: int = 4000

    def __post_init__(self):
        addresses = {private_ip(ip) for ip in (self.target, self.peer, self.monitor)}
        if len(addresses) != 3 or not 1 <= self.port <= 65535:
            raise ValueError("Cần ba IP riêng biệt và cổng Monitor hợp lệ")

    def interface(self):
        links = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show", "up"], timeout=1))
        for link in links:
            for address in link["addr_info"]:
                if address["local"] != self.target:
                    continue
                net = ipaddress.IPv4Interface(f"{self.target}/{address['prefixlen']}").network
                if all(ipaddress.IPv4Address(ip) in net and ipaddress.IPv4Address(ip) not in
                       (net.broadcast_address, net.network_address) for ip in (self.monitor, self.peer)):
                    return link["ifname"]
        raise ValueError("Target phải là địa chỉ cục bộ cùng subnet với Máy 2 và Máy 3")

    def check_monitor(self):
        source, config = monitor_request(self.monitor, self.port, "GET", "/api/lan/config", timeout=0.65)
        endpoints = config["endpoints"]
        if (source != self.target or endpoints["target_ip"] != self.target
                or endpoints["attacker_ip"] != self.peer or endpoints["monitor_ip"] != self.monitor):
            raise ValueError("Địa chỉ ba máy không khớp với God-View")
        whitelist = endpoints["whitelist_ips"]
        if not isinstance(whitelist, list) or self.monitor not in whitelist or self.peer in whitelist:
            raise ValueError("Kiểm tra whitelist của God-View")


def arguments(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--target-ip", type=private_ip, required=True)
    parser.add_argument("--peer-ip", type=private_ip, required=True, help="IPv4 Máy 2")
    parser.add_argument("--godview-ip", type=private_ip, required=True)
    parser.add_argument("--godview-port", type=int, default=4000)
    return parser


def from_args(args):
    return Scope(args.target_ip, args.peer_ip, args.godview_ip, args.godview_port)
