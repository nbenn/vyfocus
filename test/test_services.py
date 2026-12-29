import json
import os
import tempfile
import time
import unittest

from test.fake_router import router
from test.helpers import config, entries, numbers
from vyfocus.config import load_file
from vyfocus.device import device, devices
from vyfocus.model import build
from vyfocus.services import changes, health
from vyfocus.store import Routers

EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'examples')
HOME, PLAIN = (load_file(os.path.join(EXAMPLES, n)) for n in ('home.set', 'no-zones.set'))
NOW = 1_800_000_000
MORE = config("""
    load-balancing haproxy service web port 443
    load-balancing wan interface-health eth0 nexthop 192.0.2.1
    pki certificate web certificate x
    service webproxy listen-address 192.0.2.1
    service snmp community x
    service lldp disable
    vpn l2tp remote-access name-server 192.0.2.1
    protocols ospf area 0 network 192.0.2.0/24
    protocols bfd peer 192.0.2.3
""")


def status(tree, now=NOW):
    return {'time': now, **numbers(router(build(tree), now))}


def by_name(tree, found, now=NOW):
    return {h['name']: h for h in health(tree, found, now)}


class Health(unittest.TestCase):
    def test_example(self):
        found = by_name(HOME, status(HOME))
        self.assertEqual({n for n, h in found.items() if h['state'] == 'problem'}, {'BGP', 'DHCP server', 'Config'})
        self.assertEqual(found['BGP']['problems'], ['neighbour 198.51.100.12 is down'])
        self.assertEqual(found['DHCP server']['problems'], ['the range of guest is nearly full'])
        self.assertEqual(found['Time (NTP)']['facts'], ['follows 203.0.113.53, off by 0.2 ms'])
        self.assertIn('2026.03 is available', found['VyOS']['facts'])
        self.assertIn('92 % from the cache', found['DNS forwarding']['facts'])
        self.assertEqual(found['Dynamic DNS']['facts'], ['gateway.example is 203.0.113.2, updated 2026-02-03 04:05:06'])

    def test_others(self):
        found = by_name(MORE, status(MORE), 1_800_300_000)
        self.assertEqual({n: h['problems'] for n, h in found.items() if h['problems']}, {
            'HAProxy': ['web/two is down'], 'Several uplinks': ['eth4 is down'], 'Certificates': ['web expires soon'],
            'Web proxy': ['squid is not running'], 'Config': ['a change is not saved, a restart would undo it']})
        self.assertEqual(found['SNMP']['state'], 'unknown')  # the router says nothing about it
        self.assertEqual(found['L2TP']['facts'], ['2 connected'])
        self.assertEqual(found['OSPF']['facts'], ['1 of 1 neighbours up'])
        self.assertNotIn('LLDP', found)
        self.assertEqual(by_name(PLAIN, status(PLAIN))['Containers']['problems'], ['proxy is not running'])
        self.assertNotIn('private', json.dumps(status(MORE)))

    def test_without_status(self):
        for tree in (HOME, PLAIN):
            self.assertEqual({h['state'] for h in health(tree, None)}, {'unknown'})

    def test_suricata(self):
        found = status(PLAIN)
        self.assertEqual(found['suricata'], {'rules': 41822, 'updated': NOW - 40 * 86400})
        self.assertIn('older than a month', by_name(PLAIN, found)['Suricata']['problems'][0])
        self.assertIn('has no rules', by_name(PLAIN, found | {'suricata': {'rules': 0}})['Suricata']['problems'][0])
        fine = found | {'suricata': {'rules': 7, 'updated': NOW - 7200}}
        self.assertEqual(by_name(PLAIN, fine)['Suricata']['facts'], ['7 rules, 2 hours old'])
        silent = config('service suricata log eve type dns')
        self.assertEqual(by_name(silent, fine)['Suricata']['problems'], ['its log leaves out the alerts'])

    def test_blocklists(self):
        found = status(PLAIN)
        self.assertEqual(found['lists'], [{'name': 'BADHOSTS', 'entries': 200, 'updated': NOW - 5000 + 0.25}])
        for r in found['rules']:
            r['packets'] = 1234 if (r['family'], r['ruleset'], r['rule']) == ('ipv4', 'forward filter', '5') else 9
        self.assertEqual(by_name(PLAIN, found)['Blocklists'], {
            'name': 'Blocklists', 'page': 'rules', 'state': 'ok', 'problems': [], 'since': NOW - 1983500,
            'facts': ['BADHOSTS: 200 entries, 83 minutes old, 1,234 packets blocked']})
        later = by_name(PLAIN, found, NOW + 86400)['Blocklists']  # it should be fetched every 4 hours
        self.assertEqual(later['problems'], ['BADHOSTS has not been updated for too long'])
        found['lists'][0]['entries'] = 0
        self.assertEqual(by_name(PLAIN, found)['Blocklists']['problems'], ['BADHOSTS is empty'])
        self.assertNotIn('lists', status(HOME))

    def test_config_that_is_saved(self):
        def ask(saved, boot=NOW - 90_000, log=f'|{NOW - 5000}|kim|cli|x|\n|{NOW - 9000}|root|vyos-boot-config-loader|x|\n'):
            def run(*command):
                return {'stat': str(saved), 'cat': f'btime {boot}\n' if 'stat' in command[-1] else log}.get(command[0])
            return numbers(run).get('unsaved')
        self.assertEqual(ask(NOW - 4000), 0)
        self.assertEqual(ask(NOW - 6000), NOW - 5000)
        self.assertEqual(ask(NOW - 20000), NOW - 5000)          # loading the config at the start is no change
        self.assertEqual(ask(NOW - 20000, boot=NOW - 1000), 0)  # already lost
        self.assertIsNone(ask(NOW, log=None))

    def test_changes(self):
        before = status(HOME, NOW - 300)
        after = status(HOME)
        self.assertEqual(changes(HOME, None, after, NOW), [])
        self.assertEqual(changes(HOME, before, after, NOW), [])
        after['wireguard'][0]['handshake'] = NOW - 5000
        after['wireguard'][1]['handshake'] = NOW - 5
        after['clock']['good'] = False
        after['ranges'][0]['used'], after['ranges'][-1]['used'] = 33, 2
        self.assertEqual(set(changes(HOME, before, after, NOW)), {
            ('connection', False, 'WireGuard peer laptop connected'), ('connection', False, 'WireGuard peer phone is quiet'),
            ('health', True, 'Time (NTP): no time server can be used'), ('health', True, 'DHCP server: the range of lan is nearly full'),
            ('health', False, 'DHCP server: fine again, before: the range of guest is nearly full')})

    def test_openvpn(self):
        def one(*names):
            return {'time': NOW, 'openvpn': [{'interface': 'vtun1', 'up': True, 'clients': [{'name': n} for n in names]}]}
        self.assertEqual(changes({}, one('kim', 'lee'), one('lee'), NOW), [('connection', False, 'kim disconnected from vtun1')])

    def test_stored_events(self):
        with tempfile.TemporaryDirectory() as folder:
            routers = Routers(folder)
            routers.add('gateway', HOME)
            store = routers.get('gateway')
            first = status(HOME)
            store.set_status(first)
            store.set_status(first | {'clock': {'source': '', 'offset': 0, 'good': False}})
            self.assertIn('Time (NTP): no time server can be used', [e['text'] for e in store.events(7)['events']])
            self.assertEqual({h['name']: h['state'] for h in store.services()}['Time (NTP)'], 'problem')


class Device(unittest.TestCase):
    def test_list(self):
        found = {d['address']: d for d in devices(HOME, status(HOME))}
        self.assertEqual((found['192.0.2.10']['name'], found['192.0.2.10']['zone'], found['192.0.2.10']['fixed']), ('nas', 'lan', True))
        self.assertEqual((found['192.0.2.160']['name'], found['192.0.2.160']['zone'], found['192.0.2.160']['fixed']),
                         ('visitor-phone', 'guest', False))

    def test_only_this_device(self):
        def lan(address):
            return next(s for s in device(HOME, address, None, None)['reaches'] if s['zone'] == 'lan')
        self.assertEqual((lan('192.0.2.80')['kind'], lan('192.0.2.80')['allowed'][0]['service']), ('some', 'tcp 445'))
        self.assertEqual(lan('192.0.2.80')['allowed'][0]['source']['items'], [])
        self.assertEqual(lan('192.0.2.70')['kind'], 'none')

    def test_the_rest(self):
        web = device(HOME, '198.51.100.10', None, None)
        self.assertEqual([f['number'] for f in web['forwards']], ['10'])
        self.assertEqual(device(HOME, '192.0.2.71', None, None)['groups'], ['CAST'])
        with tempfile.TemporaryDirectory() as folder:
            routers = Routers(folder)
            routers.add('gateway', HOME)
            run = router(build(HOME), hours=30)
            routers.get('gateway').set_status(numbers(run))
            routers.get('gateway').add_events(entries(run, int(time.time()), 30))
            blocked = routers.get('gateway').device('192.0.2.70')['blocked']
        self.assertEqual({(b['source']['name'], b['target']['name']) for b in blocked}, {('tv', 'nas'), ('visitor-phone', 'tv')})


if __name__ == '__main__':
    unittest.main()
