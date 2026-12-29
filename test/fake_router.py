"""Answers of a router with one of the example configs, in the form that VyOS and its tools give.

For the tests, and to try the web page: python3 -m test.fake_router examples/home.set
"""
import json
import sys
import time
import zlib

from vyfocus.config import load_file
from vyfocus.model import build
from vyfocus.status import collect

HOOKS = {'forward': 'FWD', 'input': 'INP', 'output': 'OUT', 'prerouting': 'PRE'}


def router(model, now=None):
    now = int(now or time.time())

    def nft(family):
        rules = [{'metainfo': {'json_schema_version': 1}}, {'chain': {'name': 'VYOS_STATE_POLICY'}},
                 {'rule': {'chain': 'VYOS_STATE_POLICY', 'expr': [{'counter': {'packets': 9, 'bytes': 9}}]}}]
        for s in model['access'][family]['rulesets'].values():
            hook, _, prior = s['name'].partition(' ')
            name = f'{HOOKS[hook]}-{prior}' if prior else f"NAM-{s['name']}"
            numbers = [r['number'] for r in s['rules'] if not r['disabled']]
            for text in [f'{family}-{name}-{n}' for n in numbers] + [f"{name} default-action {s['default']}"]:
                packets = zlib.crc32(text.encode()) % 7 * 1234
                rules.append({'rule': {'comment': text, 'expr': [
                    {'match': {}}, {'counter': {'packets': packets, 'bytes': packets * 80}}, {'accept': None}]}})
        return {'nftables': rules}

    def leases(version):
        hosts = [h for d in model['dhcp'] if d['version'] == version for s in d['subnets'] for h in s['hosts']][:5]
        found = [(h['address'], h['name'], h['mac']) for h in hosts]
        if version == 4 and model['dhcp']:
            found.append(('192.0.2.160', 'visitor-phone', '02:00:5e:00:53:99'))
        return [{'ip': a, 'hostname': n, 'mac': m, 'pool': 'x', 'state': 'active', 'end': now + 3000 + i * 700}
                for i, (a, n, m) in enumerate(found) if a]

    def wireguard(form):
        peers = [(w['name'], p) for w in model['wireguard'] for p in w['peers']]
        return ''.join(f"{name}\t{p['public_key']}\t{form(i)}\n" for i, (name, p) in enumerate(peers))

    peers = next((t['rows'] for t in model['tables'] if t['title'] == 'IPsec connections'), [])
    groups = next((t['rows'] for t in model['tables'] if t['title'] == 'VRRP'), [])
    openvpn = [n['interface'] for n in model['networks'] if n['interface'].startswith('vtun')]
    answers = {
        'version.py show': {'version': '2026.02', 'built_by': 'somebody'},
        'cat /proc/uptime': '1983600.12 7000000.00\n',
        'df -Pk': 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda3 30000000 6100000 22300000 22% /x\n',
        'nft -j list table ip vyos_filter': nft('ipv4'), 'nft -j list table ip6 vyos_filter': nft('ipv6'),
        'dhcp.py show_server_leases --family inet6': leases(6), 'dhcp.py show_server_leases --family inet ': leases(4),
        'wg show all latest-handshakes': wireguard(lambda i: now - 70 if i % 3 != 1 else 0),
        'wg show all transfer': wireguard(lambda i: f'{i * 700_000_000 + 52_000_000}\t{i * 90_000_000 + 7_000_000}'),
        'wg show all endpoints': wireguard(lambda i: '198.51.100.77:51820' if i % 3 != 1 else '(none)'),
        'ipsec.py show_connections': [
            {'ike_connection_name': r['names'][0].replace('.', '-'), 'ike_connection_state': 'up',
             'local_id': 'private', 'children': [{'name': r['names'][0] + '-vti', 'state': 'up', 'sa': {'key': 'private'}}]}
            for r in peers],
        'openvpn.py show --mode server': [{'mode': 'server', 'intf': i, 'state': 'UNKNOWN', 'clients': [
            {'name': 'kim', 'remote_host': '198.51.100.8', 'remote_port': '5555', 'tunnel': '10.8.0.6',
             'rx_bytes': '2.7 MB', 'tx_bytes': '1.0 MB', 'online_since': 'Fri Jan 23 16:25:48 2026'}]} for i in openvpn],
        'openvpn.py show --mode': [],
        'vrrp.py show_summary': [{'data': {'iname': r['names'][0], 'ifp_ifname': 'eth1', 'state': 2, 'vrid': 10,
                                           'effective_priority': 200, 'last_transition': now - 90_000.5,
                                           'auth_data': 'private'}, 'stats': {}} for r in groups],
    }

    def run(*command):
        asked = ' '.join(command) + ' '
        found = next((v for k, v in answers.items() if k in asked), None)
        return found if found is None or isinstance(found, str) else json.dumps(found)
    return run


if __name__ == '__main__':
    print(json.dumps(collect(router(build(load_file(sys.argv[1]))))))
