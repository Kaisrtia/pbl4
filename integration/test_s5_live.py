"""Run real S5 in a disposable internal Docker network, without using the host LAN.

Requires an existing Target image (Python, iproute2, iptables) and a local Scapy install.
Usage: .venv/bin/python integration/test_s5_live.py
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def docker(*args, **kwargs):
    return subprocess.run(['docker', *args], check=True, capture_output=True, text=True,
                          timeout=kwargs.pop('timeout', 20), **kwargs).stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', default='pbl4-integration-target:latest')
    parser.add_argument('--attacker-image', help='Built attacker image; uses its own Python/Scapy installation')
    args = parser.parse_args()
    spec = importlib.util.find_spec('scapy')
    if spec is None:
        parser.error('Run using the Python environment with Scapy installed')
    scapy_root = Path(spec.origin).parent.parent
    name = 'pbl4-s5-test-' + uuid.uuid4().hex[:10]
    artifacts = ROOT / 'integration/.artifacts' / name
    artifacts.mkdir(parents=True)
    containers = []
    sniffer = None
    worker = None
    evidence = []
    network_created = False
    try:
        docker('network', 'create', '--internal', name)
        network_created = True
        endpoints = {}
        for role in ('target', 'client', 'attacker'):
            container = name + '-' + role
            image = args.attacker_image if role == 'attacker' and args.attacker_image else args.image
            python = '/opt/worker-env/bin/python3' if role == 'attacker' and args.attacker_image else 'python3'
            capabilities = ['--cap-drop', 'ALL', '--cap-add', 'NET_RAW', '--cap-add', 'NET_ADMIN'] if role == 'attacker' else ['--cap-add', 'NET_ADMIN']
            scapy_mount = [] if role == 'attacker' and args.attacker_image else ['-v', f'{scapy_root / "scapy"}:/scapy/scapy:ro', '-e', 'PYTHONPATH=/scapy']
            docker('run', '-d', '--name', container, '--network', name,
                   *capabilities, '--security-opt', 'no-new-privileges:true',
                   '--sysctl', 'net.ipv4.ip_forward=1',
                   '--sysctl', 'net.ipv4.conf.all.send_redirects=0',
                   '--sysctl', 'net.ipv4.conf.default.send_redirects=0',
                   '-v', f'{ROOT / "attacker/scripts"}:/worker:ro',
                   *scapy_mount,
                   '--entrypoint', python, image, '-c',
                   "from http.server import HTTPServer,BaseHTTPRequestHandler\n"
                   "class Handler(BaseHTTPRequestHandler):\n"
                   " def do_GET(self):\n"
                   "  self.send_response(200); self.end_headers(); self.wfile.write(b'S5 lab HTTP OK')\n"
                   "HTTPServer(('0.0.0.0',8000),Handler).serve_forever()")
            containers.append(container)
            net = json.loads(docker('inspect', '--format', '{{json .NetworkSettings.Networks}}', container))[name]
            endpoints[role] = dict(container=container, ip=net['IPAddress'], mac=net['MacAddress'])
        target, client, attacker = (endpoints[x] for x in ('target', 'client', 'attacker'))

        def target_http():
            return docker('exec', target['container'], 'python3', '-c',
                          f"import urllib.request; print(urllib.request.urlopen('http://{client['ip']}:8000', timeout=2).read().decode())")

        def neighbor():
            rows = json.loads(docker('exec', target['container'], 'ip', '-j', 'neigh', 'show', 'to', client['ip']))
            return rows[0] if rows else {}

        def attacker_state():
            return dict(forward=docker('exec', attacker['container'], 'cat', '/proc/sys/net/ipv4/ip_forward'),
                        rules=docker('exec', attacker['container'], 'iptables', '-S', 'FORWARD'))

        before = attacker_state()
        target_http()
        assert neighbor().get('lladdr') == client['mac']
        capture_code = """
import sys,time
from scapy.all import ARP,AsyncSniffer,wrpcap
s=AsyncSniffer(iface='eth0',store=True,lfilter=lambda p:p.haslayer(ARP))
s.start();time.sleep(0.3);print('READY',flush=True)
sys.stdin.read();packets=s.stop();wrpcap('/tmp/s5-evidence.pcap',packets)
print(len(packets),flush=True)
"""
        sniffer = subprocess.Popen(['docker', 'exec', '-i', target['container'], 'python3', '-u', '-c', capture_code],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert sniffer.stdout.readline().strip() == 'READY'
        for mode in ('unprotected', 'cancelled', 'static_arp'):
            if mode == 'static_arp':
                docker('exec', target['container'], 'ip', 'neigh', 'replace', client['ip'],
                       'lladdr', client['mac'], 'nud', 'permanent', 'dev', 'eth0')
            config = dict(schema_version='1.0', run_id=str(uuid.uuid4()), scenario='S5',
                          attacker_ip=attacker['ip'], target={'ip': target['ip']},
                          parameters={'duration_sec': 4, 'interval_sec': 1, 'observe': 1},
                          arp={'client_ip': client['ip'], 'target_mac': target['mac'], 'client_mac': client['mac']})
            worker_python = '/opt/worker-env/bin/python3' if args.attacker_image else 'python3'
            worker = subprocess.Popen(['docker', 'exec', '-i', attacker['container'], worker_python, '-u', '/worker/arp_spoof.py'],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            worker.stdin.write(json.dumps(config))
            worker.stdin.close()
            worker.stdin = None
            rows = []
            requests = 0
            forwarded_packets = 0
            sent_stop = False
            deadline = time.monotonic() + 15
            while worker.poll() is None and time.monotonic() < deadline:
                row = neighbor()
                rows.append(row)
                assert target_http() == 'S5 lab HTTP OK'
                requests += 1
                if row.get('lladdr') == attacker['mac']:
                    counters = docker('exec', attacker['container'], 'iptables', '-nvx', '-L', 'FORWARD')
                    for line in counters.splitlines():
                        if f"pbl4-s5-{config['run_id']}" in line:
                            forwarded_packets = max(forwarded_packets, int(line.split()[0]))
                if mode == 'cancelled' and row.get('lladdr') == attacker['mac'] and not sent_stop:
                    stop_worker(attacker['container'])
                    sent_stop = True
                time.sleep(0.15)
            output, error = worker.communicate(timeout=8)
            assert worker.returncode == 0, (output, error)
            events = [json.loads(line) for line in output.splitlines()]
            result = events[-1]['result']
            assert result['cleanup_pending'] is False, result
            assert not any(e['type'] == 'error' for e in events), events
            assert result['measurements']['send_calls_succeeded'] > 0, result
            restored = result['measurements']['restore_send_calls_by_endpoint']
            assert restored['target'] == 6, result
            assert restored['client'] in ((0, 6) if mode == 'cancelled' else (6,)), result
            assert result['measurements']['restore_send_calls_succeeded'] == sum(restored.values()), result
            if mode == 'static_arp':
                assert all(r.get('lladdr') == client['mac'] and 'PERMANENT' in r.get('state', []) for r in rows), rows
            else:
                assert any(r.get('lladdr') == attacker['mac'] for r in rows), (rows, events)
                assert forwarded_packets > 0, 'No packets observed through the scoped FORWARD rule'
            if mode == 'cancelled':
                assert sent_stop and result['outcome'] == 'INCONCLUSIVE'
            assert neighbor().get('lladdr') == client['mac'], neighbor()
            assert attacker_state() == before
            evidence.append(dict(mode=mode, http_success=requests, forwarded_packets_observed=forwarded_packets,
                                 neighbors=rows, result=result))
            (artifacts / 'results.json').write_text(json.dumps(dict(endpoints=endpoints, runs=evidence), indent=2))
            print(f'{mode}: real ARP verified, {requests} HTTP requests succeeded, cleanup verified', flush=True)
            worker = None
        sniffer.stdin.close()
        sniffer.stdin = None
        output, error = sniffer.communicate(timeout=5)
        assert sniffer.returncode == 0, error
        docker('cp', f"{target['container']}:/tmp/s5-evidence.pcap", str(artifacts / 's5-evidence.pcap'))
        sniffer = None
        print(f'Evidence saved to {artifacts}', flush=True)
    finally:
        if worker and worker.poll() is None:
            try:
                stop_worker(name + '-attacker')
                worker.communicate(timeout=8)
            except (OSError, subprocess.SubprocessError):
                pass
        if sniffer and sniffer.poll() is None:
            try:
                sniffer.communicate(timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
        for container in reversed(containers):
            docker('rm', '-f', container)
        if network_created:
            docker('network', 'rm', name)


def stop_worker(container):
    docker('exec', container, 'python3', '-c',
           "import os,signal; from pathlib import Path\n"
           "for p in Path('/proc').glob('[0-9]*/cmdline'):\n"
           " try:\n"
           "  if b'/worker/arp_spoof.py' in p.read_bytes().split(b'\\0'): os.kill(int(p.parent.name),signal.SIGTERM)\n"
           " except (ProcessLookupError,FileNotFoundError): pass")


if __name__ == '__main__':
    main()
