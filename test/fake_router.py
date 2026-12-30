"""Answers of a router with one of the example configs, in the form that VyOS and its tools give.

For the tests, and to try the web page: python3 -m test.fake_router examples/home.set http://127.0.0.1:8080 <token>
"""
import datetime
import json
import random
import re
import sys
import tempfile
import time
import zlib

from vyfocus.config import load_file
from vyfocus.model import build
from vyfocus.exporter import cli

MESSAGES = [  # (hours ago, unit, text), as OpenSSH, FRR, strongSwan, keepalived and others write them
    (0.4, 'ssh.service', 'Accepted publickey for admin from 192.0.2.11 port 50512 ssh2: ED25519 SHA256:private'),
    (0.5, 'ssh.service', 'Invalid user hunter2 from 203.0.113.99 port 41022'),
    (0.5, 'ssh.service', 'Failed password for invalid user hunter2 from 203.0.113.99 port 41022 ssh2'),
    (0.6, 'ssh.service', 'Failed password for admin from 203.0.113.99 port 41023 ssh2'),
    (0.5, 'sshguard.service', 'Blocking "203.0.113.99/32" for 120 secs (3 attacks in 2 secs, after 1 abuses over 2 secs.)'),
    (0.7, 'frr.service', '[M59KS-A3ZXZ] bgp_update_receive: rcvd End-of-RIB for IPv4 Unicast from 198.51.100.11'),
    (3.1, 'frr.service', '%ADJCHANGE: neighbor 198.51.100.11(lb1) in vrf default Down BGP Notification send'),
    (3.0, 'frr.service', '%ADJCHANGE: neighbor 198.51.100.11(lb1) in vrf default Up'),
    (0.8, 'frr.service', 'AdjChg: Nbr 192.0.2.250(default) on eth1:192.0.2.1: Full -> Down (InactivityTimer)'),
    (0.7, 'strongswan.service', '09[IKE] <warehouse|3> IKE_SA warehouse[3] established between 192.0.2.1[a]...198.51.100.2[b]'),
    (0.3, 'keepalived.service', '(OFFICE) Entering MASTER STATE'),
    (20, 'dhclient@eth0.service', 'No DHCPOFFERS received.'),
    (0.2, 'kernel', 'igc 0000:02:00.0 eth2: NIC Link is Down'),
    (30, 'kernel', 'Out of memory: Killed process 812 (some-container) total-vm:1kB'),
    (26, 'systemd', "certbot.service: Failed with result 'exit-code'."),
    (26, 'systemd', 'Started certbot.service - private.'),
]
BLOCKED = [  # (how often in an hour, prefix, in, out, source, target, protocol, port)
    (3, 'ipv4-NAM-WAN-LOCAL-default-D', 'eth0', '', '203.0.113.99', '203.0.113.2', 'TCP', 22),
    (9, 'ipv4-NAM-WAN-LOCAL-default-D', 'eth0', '', '203.0.113.{}', '203.0.113.2', 'TCP', 23),
    (5, 'ipv4-NAM-WAN-LOCAL-default-D', 'eth0', '', '203.0.113.{}', '203.0.113.2', 'UDP', 5060),
    (4, 'ipv4-NAM-THINGS-WAN-default-R', 'eth1.20', 'eth0', '192.0.2.80', '203.0.113.200', 'TCP', 443),
    (2, 'ipv4-NAM-THINGS-LAN-default-D', 'eth1.20', 'eth1', '192.0.2.70', '192.0.2.10', 'TCP', 445),
    (1, 'ipv4-NAM-GUEST-WAN-10-D', 'eth1.30', 'eth0', '192.0.2.160', '203.0.113.25', 'TCP', 25),
    (1, 'STATE-POLICY-INV-D', 'eth1', 'eth0', '192.0.2.11', '203.0.113.201', 'TCP', 443),
    (1, 'ipv4-zone_things-default-D', 'eth1.30', 'eth1.20', '192.0.2.160', '192.0.2.70', 'ICMP', None),
    (6, 'ipv4-NAM-ALL-default-A', 'eth1', 'eth0', '192.0.2.11', '203.0.113.202', 'TCP', 443),
]
ALERTS = [  # (hours ago, name, category, severity, source, port, target, port)
    (0.3, 'ET SCAN Suspicious inbound to MSSQL port 1433', 'Potentially Bad Traffic', 2, '192.0.2.150', 50111, '192.0.2.20', 1433),
    (0.4, 'ET MALWARE Example Botnet Check-in', 'A Network Trojan was detected', 1, '192.0.2.150', 50112, '203.0.113.66', 443),
    (0.6, 'ET MALWARE Example Botnet Check-in', 'A Network Trojan was detected', 1, '192.0.2.150', 50113, '203.0.113.66', 443),
    (0.5, 'ET INFO Observed DNS Query to .cloud TLD', 'Misc activity', 3, '192.0.2.21', 50114, '198.51.100.53', 53),
    (0.5, 'SURICATA STREAM Packet with invalid timestamp', 'Generic Protocol Command Decode', 3, '203.0.113.80', 443,
     '192.0.2.21', 50115),
    (30, 'ET INFO Observed DNS Query to .cloud TLD', 'Misc activity', 3, '192.0.2.22', 50116, '198.51.100.53', 53),
]
HOOKS = {'forward': 'FWD', 'input': 'INP', 'output': 'OUT', 'prerouting': 'PRE'}


def journal(now, hours):
    """[(time, unit, text)]"""
    chance = random.Random(1)
    out = [(now - ago * 3600, unit, text) for ago, unit, text in MESSAGES]
    for hour in range(hours):
        for often, prefix, inside, outside, source, target, protocol, port in BLOCKED:
            for _ in range(chance.randint(0, 2 * often)):
                ports = f'SPT={chance.randint(30000, 60000)} DPT={port} ' if port else 'TYPE=8 CODE=0 '
                out.append((now - (hour + chance.random()) * 3600, 'kernel',
                            f'[{prefix}]IN={inside} OUT={outside} MAC=private SRC={source.format(chance.randint(3, 98))} '
                            f'DST={target} LEN=60 TTL=57 PROTO={protocol} {ports}WINDOW=64240 SYN URGP=0 '))
    return sorted(out)


def eve(now):
    """As Suricata writes it"""
    out = [{'timestamp': '2020-01-01T00:00:00.000000+0000', 'event_type': 'dns', 'dns': {'rrname': 'private.example'}}]
    for i, (ago, name, category, severity, source, port, target, to) in enumerate(ALERTS):
        moment = datetime.datetime.fromtimestamp(now - ago * 3600, datetime.timezone.utc)
        out.append({'timestamp': moment.strftime('%Y-%m-%dT%H:%M:%S.%f+0000'), 'flow_id': i, 'in_iface': 'eth1', 'event_type': 'alert',
                    'src_ip': source, 'src_port': port, 'dest_ip': target, 'dest_port': to, 'proto': 'UDP' if 53 in (port, to) else 'TCP',
                    'alert': {'action': 'allowed', 'gid': 1, 'signature_id': 2000000 + severity, 'rev': 1, 'signature': name,
                              'category': category, 'severity': severity}, 'http': {'hostname': 'private.example'}})
    return ''.join(json.dumps(x, separators=(',', ':')) + '\n' for x in out)


def unit(name, state='active', since=0, load='loaded'):
    return f'Id={name}\nLoadState={load}\nActiveState={state}\nActiveEnterTimestamp={f"@{since}" if since else ""}\n'


def haproxy(backend, server, state):
    """VyOS turns the answer of HAProxy into this"""
    return [{'pos': i, 'name': {k: v}} for i, (k, v) in enumerate(
        {'pxname': backend, 'svname': server, 'status': state}.items())]


def router(model, now=None, hours=2):
    now = int(now or time.time())
    entries = journal(now, hours)

    def journalctl(asked):
        since, until = (int(re.search(rf'--{x}=@(\d+)', asked)[1]) for x in ('since', 'until'))
        found = [(t, {'MESSAGE': text, 'PRIORITY': '6', 'SYSLOG_IDENTIFIER': unit.partition('.')[0], '_TRANSPORT': 'syslog',
                      '_SYSTEMD_UNIT': unit} | {'kernel': {'_TRANSPORT': 'kernel', '_SYSTEMD_UNIT': None},
                                                'systemd': {'_SYSTEMD_UNIT': 'init.scope'}}.get(unit, {})) for t, unit, text in entries]
        found += [(now - 60 * i - 10, {'MESSAGE': 'private', 'PRIORITY': '3', 'SYSLOG_IDENTIFIER': p})
                  for i, p in enumerate(('snmpd', 'snmpd', 'sshd', 'dhclient'))]
        return ''.join(json.dumps({**entry, '__REALTIME_TIMESTAMP': str(int(t * 1e6))}) + '\n'
                       for t, entry in sorted(found, key=lambda x: x[0]) if since <= t <= until)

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
        entries = [{'ip-address': a, 'hostname': n and n + '.', 'hw-address': m, 'subnet-id': 1, 'state': 0,
                    'cltt': now - 600, 'valid-lft': 3600 + i * 700} for i, (a, n, m) in enumerate(found) if a]
        return {'result': 0 if entries else 3, 'arguments': {'leases': entries}}

    def kea(version):
        return {'result': 0, 'arguments': {f'Dhcp{version}': {'shared-networks': [
            {'name': 'x', f'subnet{version}': [{'id': 1, 'subnet': 'private'}]}]}}}

    def wireguard(form):
        peers = [(w['name'], p) for w in model['wireguard'] for p in w['peers']]
        return ''.join(f"{name}\t{p['public_key']}\t{form(i)}\n" for i, (name, p) in enumerate(peers))

    peers = next((t['rows'] for t in model['tables'] if t['title'] == 'IPsec connections'), [])
    groups = next((t['rows'] for t in model['tables'] if t['title'] == 'VRRP'), [])
    openvpn = [n['interface'] for n in model['networks'] if n['interface'].startswith('vtun')]
    bgp = [n['address'] for n in (model['routing']['bgp'] or {'neighbors': []})['neighbors']]
    suricata = any(line.startswith('service suricata') for line in model['lines'])
    lists = [g['name'] for g in model['groups'] if g['kind'] == 'remote-group']
    answers = {
        'find /config/firewall': ''.join(f'{now - 5000}.25 /config/firewall/R_{n}.txt\n' for n in lists),
        '/config/firewall/R_': '200\n',
        **({'cat /run/suricata/suricata.yaml': 'outputs:\n  - eve-log:\n      enabled: yes\n      filetype: regular #regular|syslog\n'
                                               '      filename: eve.json\n',
            'find /var/log/suricata': '/var/log/suricata/eve.json\n', '"event_type":"alert"': eve(now),
            'find /var/lib/suricata': str(now - 40 * 86400), 'awk /^(alert': '41822\n'} if suricata else {}),
        'systemctl show': '\n'.join([
            *(unit(f'{u}.service', since=now - 1983500) for u in (
                'pdns-recursor', 'chrony', 'isc-kea-dhcp4-server', 'ssh', 'strongswan', 'frr', 'keepalived', 'node_exporter',
                'haproxy', 'vyos-wan-load-balance', 'accel-ppp@l2tp', 'suricata', 'vyos-domain-resolver')),
            *(unit(f'openvpn@{i}.service', since=now - 90000) for i in openvpn),
            unit('ddclient.service', 'active', now - 90000), unit('squid.service', 'failed'),
            unit('nginx.service', 'inactive', load='not-found')]),
        'rec_control get-all': 'all-outqueries\t5210\ncache-hits\t61044\ncache-misses\t4980\nquestions\t81234\n'
                               'servfail-answers\t112\noutgoing-timeouts\t61\n',
        'dns.py show_dynamic_status': [{'host': h, 'ipv4': '203.0.113.2', 'status-ipv4': 'good', 'mtime': '2026-02-03 04:05:06'}
                                       for d in model['dns']['dynamic'] for h in d['hosts']],
        'dhcp.py show_server_pool_statistics': [
            {'pool': d['name'], 'size': 33, 'leases': 31 if d['name'] == 'guest' else 12, 'available': 2, 'use_percentage': 94}
            for d in model['dhcp']],
        'chronyc -c tracking': 'CB007135,203.0.113.53,3,1800000000.1,-0.000213,0.0001,0.0002,-7.1,0.0,0.1,0.01,0.001,1030.0,Normal\n',
        'pki.py show_certificate': 'Certificates:\nName    Type    Subject CN    Issuer CN    Issued    Expiry    Revoked\n'
                                   '------  ------  ----------  -------  ------  ------  ------\n'
                                   'web     Server  CN=web.example  CN=Some CA  2026-11-01 10:00:00  2027-01-20 10:00:00  No  Yes  No\n',
        'haproxy.py show': {'frontend': [], 'backend': [], 'server': [haproxy('web', 'one', 'UP'), haproxy('web', 'two', 'DOWN')]},
        'load-balancing_wan.py show_summary': {'eth0': {'state': True}, 'eth4': {'state': False}},
        'container.py show_container': [{'Names': ['proxy'], 'State': 'exited', 'Image': 'private'}],
        'accelppp.py show_sessions': [{'username': 'private'}, {'username': 'private'}],
        'show bgp summary json': {'ipv4Unicast': {'as': 1, 'peers': {
            a: {'state': 'Established' if i == 0 else 'Active'} for i, a in enumerate(bgp)}}},
        'show ip ospf neighbor json': {'neighbors': {'192.0.2.250': [{'nbrState': 'Full/DR'}]}},
        'show bfd peers json': '% BFD is not running',
        'stat -c %Y': str(now - 7100),
        'motd.d/10-vyos-update': '---\nCurrent version: 2026.02\nUpdate available: \x1b[1;34m2026.03\x1b[0m\n---\n',
        'cat /usr/share/vyos/version.json': {'version': '2026.02', 'built_by': 'somebody'},
        'cat /proc/stat': f'cpu  9000 0 3000 380000 1000 0 500 0 0 0\ncpu0 1 2 3\ncpu1 0 0 0\nbtime {now - 1983600}\n',
        'cat /config/archive/commits': f'|{now - 7000}|admin|cli|let the scanner in|\n|{now - 90000}|admin|cli|commit|\n',
        'cat /proc/net/dev': 'Inter-|   Receive  |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes\n'
                             + ''.join(f"{n['interface']:>6}: {(i + 1) * 9_000_000} 9 0 0 0 0 0 0 {(i + 1) * 4_000_000} 4 0 0 0 0 0 0\n"
                                       for i, n in enumerate(model['networks'])),
        'cat /proc/meminfo': 'MemTotal:        4000000 kB\nMemFree:          200000 kB\nMemAvailable:    2600000 kB\n',
        'cat /proc/loadavg': '0.61 0.40 0.31 1/200 1234\n',
        'cat /proc/uptime': '1983600.12 7000000.00\n',
        'df -Pk': 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda3 30000000 6100000 22300000 22% /x\n',
        'nft -j -t list table ip vyos_filter': nft('ipv4'), 'nft -j -t list table ip6 vyos_filter': nft('ipv6'),
        'kea 4 lease4-get-all': leases(4), 'kea 6 lease6-get-all': leases(6), 'kea 4 config-get': kea(4), 'kea 6 config-get': kea(6),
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
        if command[0] == 'journalctl':
            return journalctl(asked)
        found = next((v for k, v in answers.items() if k in asked), None)
        return found if found is None or isinstance(found, str) else json.dumps(found)
    return run


def main(path, url, token):
    """Sends what a router with this config would send, with the events of three days"""
    now, tree = int(time.time()), load_file(path)
    answer = router(build(tree), now, hours=72)
    with tempfile.TemporaryDirectory() as folder:
        cli.State(folder).set(events={url: now - 72 * 3600})
        for _ in range(3):  # it sends at most a day in one run
            problems = cli.once({'name': 'gateway', 'textfile': '', 'state': folder, 'vyfocus': {'url': url, 'token': token}},
                                lambda *c: json.dumps(tree) if 'configuration' in c else answer(*c), now)
    print(*problems or ['Sent'], sep='\n')


if __name__ == '__main__':
    main(*sys.argv[1:])
