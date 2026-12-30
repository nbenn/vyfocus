"""What is tested: two example configs, the devices around the router, and what has to come out.

A lab is an example config with a few changes, so that VyOS accepts it and there is something to see. Every port of the
router has a second one on the same cable, behind which the invented devices live, see guest.py.
"""
import collections
import ipaddress
import os
import shlex

from vyfocus.check import check
from vyfocus.config import ConfigError, load, set_lines, strip
from vyfocus.services import health
from vyfocus.stats import SINGLE

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOST = '10.0.2.2'  # the computer that runs QEMU, as the router sees it
FILES, SERVER = 8098, 8099
TOKEN = 'integration-test'
MANAGEMENT = 'eth4'
COMMENT = 'integration test'
SETTINGS = f'''
[vyfocus]
url = "http://{HOST}:{SERVER}"
token = "{TOKEN}"

[loki]
url = "http://{HOST}:3100"
'''
MOST_CPU = 2  # percent of a core for the exporter
TCP, UDP = (22, 25, 53, 80, 443, 445, 12345), (123, 12345, 51820)
# The example keys of RFC 7748, chapter 6.1: of a device, and of the router
KEY, PUBLIC = 'dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=', 'hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo='
ROUTER_KEY = 'XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os='

COMMON = f"""
interfaces ethernet {MANAGEMENT} address dhcp
system config-management commit-revisions 20
system task-scheduler task vyfocus executable path /config/vyfocus/vyfocus-exporter.pyz
system task-scheduler task vyfocus interval 1m
service monitoring prometheus node-exporter collectors textfile
service monitoring prometheus frr-exporter
"""

LABS = {
    'home': {
        'example': 'home.set',
        # No DHCP server on that side; and no account with an invented password hash, which VyOS refuses
        'without': ('interfaces ethernet eth0 address', 'system login user', 'service monitoring prometheus node-exporter listen-address'),
        'replace': {'cHVibGljcHVibGljcHVibGljcHVibGljcHVibGljcHU=': PUBLIC},
        'more': f"""
            interfaces wireguard wg0 private-key {ROUTER_KEY}
            interfaces ethernet eth0 address 203.0.113.2/25
            firewall zone lab member interface {MANAGEMENT}
            firewall zone lab from local firewall name ALL
            firewall zone local from lab firewall name ALL
            firewall ipv4 name THINGS-LAN default-log
            firewall ipv4 name THINGS-WAN default-log
            firewall ipv4 name WAN-LOCAL default-log
        """,
        # name: (port of the router, VLAN, address of the router, devices)
        'networks': {
            'wan': ('eth0', None, '203.0.113.2/25', ['203.0.113.50']),
            'lan': ('eth1', None, '192.0.2.1/26', ['192.0.2.10', '192.0.2.11']),
            'lan6': ('eth1', None, '2001:db8:0:1::1/64', ['2001:db8:0:1::10']),
            'things': ('eth1', 20, '192.0.2.65/26', ['192.0.2.70', '192.0.2.80', '192.0.2.90']),
            'guest': ('eth1', 30, '192.0.2.129/26', ['192.0.2.150']),
            'servers': ('eth1', 40, '198.51.100.1/25', ['198.51.100.10', '198.51.100.20']),
            'servers6': ('eth1', 40, '2001:db8:0:4::1/64', ['2001:db8:0:4::10']),
        },
        'wireguard': {'name': 'vpn', 'key': KEY, 'address': '192.0.2.194', 'behind': 'wan', 'endpoint': '203.0.113.2:51820',
                      'router': '192.0.2.193'},
        'lease': 'guest',
        'login': ('lan', '192.0.2.1'),
        'status': {
            'leases': lambda x: any(e['address'].startswith('192.0.2.1') and e['mac'] for e in x),
            'wireguard': lambda x: len(x) == 2 and sum(e['handshake'] > 0 and e['received'] > 0 for e in x) == 1,
            'dns': lambda x: x['questions'] >= 0, 'ranges': lambda x: {e['name'] for e in x} == {'lan', 'things', 'guest'},
            'neighbors': lambda x: {(e['protocol'], e['address'], e['up']) for e in x} == {
                ('BGP', '198.51.100.11', False), ('BGP', '198.51.100.12', False)},
        },
        'bgp': {'198.51.100.11': 0, '198.51.100.12': 0},
        'blocked': {'source': '192.0.2.70', 'target': '192.0.2.10', 'ruleset': 'THINGS-LAN', 'rule': 'default', 'in': 'eth1.20',
                    'out': 'eth1', 'protocol': 'tcp', 'port': '445'},
    },
    'no-zones': {
        'example': 'no-zones.set',
        # There is no image for the container, and no key for the account
        'without': ('container', 'system login user'),
        'replace': {'https://lists.example.net': f'http://{HOST}:{FILES}'},
        'more': f"""
            interfaces wireguard wg0 private-key {ROUTER_KEY}
            interfaces wireguard wg0 peer head public-key bGFwdG9wbGFwdG9wbGFwdG9wbGFwdG9wbGFwdG9wbGE=
            vpn ipsec authentication psk warehouse id 203.0.113.10
            vpn ipsec authentication psk warehouse id 203.0.113.77
            vpn ipsec authentication psk warehouse secret invented
            firewall ipv4 forward filter default-log
            firewall ipv4 input filter rule 90 action accept
            firewall ipv4 input filter rule 90 inbound-interface name {MANAGEMENT}
        """,
        'networks': {
            'wan': ('eth0', None, '203.0.113.10/24', ['203.0.113.50']),
            'office': ('eth1', None, '192.0.2.1/26', ['192.0.2.20', '192.0.2.21']),
            'workshop': ('eth2', None, '192.0.2.65/26', ['192.0.2.80']),
            'guests': ('eth3', None, '192.0.2.129/26', ['192.0.2.150']),
        },
        'login': ('office', '192.0.2.1'),
        'reads': '/var/log/suricata',  # the log with the alerts
        'status': {
            'vrrp': lambda x: [(e['group'], e['state']) for e in x] == [('OFFICE', 'master')],
            'ipsec': lambda x: len(x) == 1 and not x[0]['up'],
            'lists': lambda x: [(e['name'], e['entries']) for e in x] == [('BADHOSTS', 2)] and x[0]['updated'] > 0,
            'suricata': lambda x: x['rules'] >= 0,
        },
        'blocked': {'source': '192.0.2.150', 'target': '192.0.2.20', 'ruleset': 'forward filter', 'rule': 'default',
                    'in': 'eth3', 'out': 'eth1', 'protocol': 'tcp', 'port': '445'},
    },
}
LIST = '203.0.113.66\n2001:db8:bad::/48\n# invented\n'
EVERYWHERE = {'version': bool, 'uptime': lambda x: x > 0, 'units': lambda x: any(u['unit'] == 'ssh.service' for u in x),
              'rules': lambda x: any(r['packets'] for r in x), 'clock': lambda x: 'good' in x, 'memory': lambda x: 0 < x['available'] < x['total'],
              'load': lambda x: x >= 0, 'cores': lambda x: x == 2, 'processor': lambda x: x['busy'] > 0 and x['idle'] > 0,
              'interfaces': lambda x: all(i['received'] and i['sent'] for i in x if i['name'] in ('eth0', 'eth1')) and len(x) >= 5, 'disk': lambda x: x['size'] > x['used'], 'unsaved': lambda x: x > 0}


def config(name):
    """The `set` lines, without the word"""
    lab, out = LABS[name], []
    with open(os.path.join(ROOT, 'examples', lab['example']), encoding='utf-8') as f:
        lines = set_lines(load(f.read()))
    for line in lines:
        # Reading a config removes its secrets, and this one has to be a real key
        if not line.startswith(lab['without']) and ' private-key ' not in line:
            for old, new in lab['replace'].items():
                line = line.replace(old, new)
            out.append(line)
    return out + [x.strip() for x in (COMMON + lab['more']).splitlines() if x.strip()]


def tree(name):
    return load('\n'.join('set ' + line for line in config(name)))


def probes(name):
    """Connections to try, each with what vyfocus expects. Without those that depend on something else"""
    lab, known = LABS[name], tree(name)
    places = [(net, str(ipaddress.ip_interface(router).ip), devices) for net, (_, _, router, devices) in lab['networks'].items()]
    if 'wireguard' in lab:
        places.append((lab['wireguard']['name'], lab['wireguard']['router'], [lab['wireguard']['address']]))
    out = []
    for net, own, sources in places:
        for source in sources:
            targets = [own] + [d for other, _, devices in places if other != net for d in devices]
            for target in targets:
                if (':' in source) != (':' in target):
                    continue
                for protocol, port in [('ping', None), *(('tcp', p) for p in TCP), *(('udp', p) for p in UDP)]:
                    expected = _expected(known, source, target, protocol, port)
                    if expected:
                        out.append({'source': source, 'target': target, 'protocol': protocol, 'port': port, 'expected': expected})
    return out


def _expected(known, source, target, protocol, port):
    try:
        found = check(known, source, target, protocol, port)
    except ConfigError:
        return None
    if found['verdict'] == 'accept' and any(n.startswith('the replies are blocked') for n in found['notes']):
        return 'drop'
    return found['verdict'] if found['verdict'] in ('accept', 'drop', 'reject') else None


def setup(name):
    """A script for VyOS that loads the config, and notes every line it refuses"""
    # `set` ends without an error even if it refuses the line
    lines = [f"set {line} > /tmp/line 2>&1; grep -q failed /tmp/line && echo {shlex.quote(line)} $(cat /tmp/line) >> /tmp/refused"
             for line in config(name)]
    return '\n'.join(['#!/bin/vbash', 'source /opt/vyatta/etc/functions/script-template', ': > /tmp/refused', 'configure',
                      *lines, "commit > /tmp/commit 2>&1", 'save', 'exit', ''])


CHANGE = f"""#!/bin/vbash
source /opt/vyatta/etc/functions/script-template
configure
set system static-host-mapping host-name added inet 192.0.2.40
commit comment '{COMMENT}'
exit
"""


class Findings(list):
    """What is not as it should be"""

    def expect(self, fine, text):
        print(('ok      ' if fine else 'PROBLEM ') + text)
        if not fine:
            self.append(text)


def judge(name, results, store, now):
    """results: from guest.py and run.py. store: what vyfocus has got from the router. -> Findings"""
    out, lab = Findings(), LABS[name]
    out.expect(not results['refused'], f"VyOS accepts every line of the config{_list(results['refused'])}")
    versions = store.versions() if store else []
    out.expect(versions, 'the commit hook has sent the config')
    if not versions:
        return out
    sent = store.load(versions[0]['id'])
    missing = set(set_lines(strip(tree(name)))) - set(set_lines(sent))
    out.expect(not missing, f'the config arrives as it was entered{_list(missing)}')
    out.expect('added' in sent.get('system', {}).get('static-host-mapping', {}).get('host-name', {}), 'the exporter sends a change again that vyfocus has missed')

    tried = [r for r in results['probes'] if r['got'] != 'unknown']
    wrong = [f"{r['protocol']} {r['port'] or ''} {r['source']} -> {r['target']}: vyfocus says {r['expected']}, VyOS does {r['got']}"
             for r in tried if r['got'] != r['expected']]
    kinds = {r['expected'] for r in tried}
    out.expect(len(tried) > 50 and {'accept', 'drop'} <= kinds, f'{len(tried)} connections tried, with {", ".join(sorted(kinds))}')
    out.expect(not wrong, f'the firewall does what vyfocus says{_list(wrong)}')

    status, log = store.status(), store.events(1)
    out.expect(status, 'the task scheduler has sent the numbers')
    if not status or not log:
        return out
    for part, fine in {**EVERYWHERE, **lab['status']}.items():
        found = status.get(part)
        try:
            good = found is not None and fine(found)
        except (KeyError, TypeError, IndexError):
            good = False
        out.expect(good, f'numbers, {part}' + ('' if good else f': {str(found)[:300]}'))
    unknown = [h['name'] for h in health(sent, status, now) if h['state'] == 'unknown']
    out.expect(not unknown, f'there is something to say about every service{_list(unknown)}')

    # The change of the config was made while vyfocus was down
    for place, texts in (('vyfocus', [e['text'] for e in log['events']]), ('Loki', [e[3] for e in results['loki']])):
        for part in ('no such user', f': {COMMENT}', 'the router started'):
            out.expect(any(part in t for t in texts), f'{place} has the event "{part.strip(": ")}"')
    out.expect(any(lab['blocked'].items() <= b.items() for b in store.blocked()), 'and a blocked packet, with the right rule set')
    twice = [e for e, n in collections.Counter(tuple(e) for e in results['loki'] if e[1] != 'blocked').items() if n > 1]
    out.expect(not twice, f'Loki gets every event once{_list(map(str, twice))}')
    out.expect(lab.get('reads', '') in ' '.join(results['asked']), 'the exporter finds the log of Suricata, if there is one')

    found = results['prometheus']
    out.expect(found.get('error') == '0' and found.get('version') == status.get('version'),
               f'Prometheus gets the numbers from node-exporter: {found}')
    live = results['stats']
    missing = [k for k in SINGLE if live.get(k) is None] + [k for k in ('rx', 'tx', 'link') if 'eth0' not in live.get(k, {})]
    out.expect(not missing, f'vyfocus gets all live numbers from Prometheus{_list(missing)}')
    out.expect(live.get('bgp_up') == lab.get('bgp', {}), f"and the state of BGP: {live.get('bgp_up')}")
    live = results['live'] or {'times': [], 'interfaces': {}, 'cpu': None}
    gaps = [round(b - a, 1) for a, b in zip(live['times'], live['times'][1:])]
    out.expect(sum(1.5 < g < 4 for g in gaps) >= 4, f'while somebody looks, the exporter sends every 2 seconds: {gaps}')
    out.expect(live['cpu'] is not None and any(live['interfaces'].get(MANAGEMENT, {}).get('rx', [])), f"with traffic and processor ({live['cpu']} %)")
    cost = results['cost']
    out.expect(cost.get('running', '0') != '0', 'the exporter stays running')
    out.expect(cost.get('percent', 99) < MOST_CPU, f"the exporter takes {cost.get('percent')} % of a core, CPU seconds: {cost}")
    return out


def _list(items):
    items = sorted(items)
    more = [f'and {len(items) - 40} more'] if len(items) > 40 else []
    return ''.join(f'\n          {x}' for x in [*items[:40], *more])
