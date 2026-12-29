import json
import os
import tempfile
import unittest
from unittest import mock

from test.fake_router import router
from test.helpers import config, entries, numbers
from vyfocus.config import load_file
from vyfocus.events import HOUR, KEEP, add, notice, summary
from vyfocus.exporter import journal
from vyfocus.exporter.journal import blocked_packet, message
from vyfocus.model import build
from vyfocus.store import Routers

HOME, PLAIN = (load_file(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'examples', n)) for n in ('home.set', 'no-zones.set'))
NOW = 1_800_000_000 + 1800  # half past


def sent(tree=HOME, hours=2):
    return entries(router(build(tree), NOW, hours=hours), NOW, hours)


def texts(entries):
    return [e['text'] for e in entries]


class Router(unittest.TestCase):
    def test_packets(self):
        rest = 'IN=eth0 OUT= MAC=02:00 SRC=203.0.113.9 DST=203.0.113.2 LEN=60 PROTO=TCP SPT=4 DPT=22 SYN '
        for prefix, expected in (
                ('ipv4-NAM-WAN-LOCAL-default-D', ('WAN-LOCAL', 'default')), ('ipv4-NAM-A-10-20-R', ('A-10', '20')),
                ('ipv4-FWD-filter-10-D', ('forward filter', '10')), ('ipv4-INP-filter-default-D', ('input filter', 'default')),
                ('ipv4-zone_lan-default-D', ('zone lan', 'default')), ('STATE-POLICY-INV-D', ('state-policy', 'invalid')),
                ('ipv4-NAM-A-10-A', None), ('DST-NAT-10', None), ('STATE-POLICY-EST-A', None)):
            for space in ('', ' '):
                with self.subTest(prefix):
                    found = blocked_packet(f'[{prefix}]{space}{rest}')
                    self.assertEqual(found and (found['ruleset'], found['rule']), expected)
        self.assertEqual(blocked_packet('[ipv6-NAM-A-default-D]IN=eth1 OUT=eth0 SRC=2001:db8::1 DST=2001:db8::2 '
                                        'PROTO=ICMPv6 TYPE=1 [SRC=2001:db8::3 DST=2001:db8::4 PROTO=TCP ]'),
                         {'family': 'ipv6', 'ruleset': 'A', 'rule': 'default', 'in': 'eth1', 'out': 'eth0', 'port': '',
                          'source': '2001:db8::1', 'target': '2001:db8::2', 'protocol': 'icmpv6'})
        for other in ('', 'eth0: something', '[ipv4-NAM-A-10-D]IN=eth0', '[x]IN=eth0 SRC=192.0.2.1'):
            self.assertIsNone(blocked_packet(other))

    def test_alerts(self):
        found = add(None, sent(PLAIN), NOW)
        self.assertEqual({(a['name'].split()[1], a['severity'], a['port'], a['count']) for a in found['alerts']}, {
            ('SCAN', 2, '1433', 1), ('MALWARE', 1, '443', 1), ('INFO', 3, '53', 1), ('STREAM', 3, '443', 1)})
        self.assertNotIn('private', json.dumps(found))
        self.assertEqual(add(None, sent(), NOW)['alerts'], [])  # there is no Suricata
        shown = summary(found, PLAIN, [{'address': '192.0.2.150', 'name': 'camera'}], 1, NOW)['alerts']
        self.assertEqual([(a['severity'], a['source']['name'], a['service'], a['count']) for a in shown[:2]],
                         [(1, 'camera', 'tcp 443', 2), (2, 'camera', 'tcp 1433', 1)])

    def test_alerts_in_the_journal(self):
        line = json.dumps({'timestamp': '2027-01-15T09:05:00.000000+0100', 'event_type': 'alert', 'src_ip': '2001:0db8:0000:0000:0000:0000:0000:0007',
                           'dest_ip': '192.0.2.1', 'proto': 'ICMP', 'alert': {'signature': 'x', 'signature_id': 1, 'severity': 3}})

        def run(*command):
            if command[0] == 'cat' and 'suricata' in command[1]:
                return '  - eve-log:\n      filetype: syslog #x\n      filename: eve.json\n'
            if 'suricata.service' in command:
                return ''.join(json.dumps({'MESSAGE': m, '__REALTIME_TIMESTAMP': f'{NOW}000000'}) + '\n' for m in (line, 'x', '{"a": 1}'))
            return ''
        moment = 1_800_000_300  # of the alert itself
        (_, labels, text), = journal.collect(run, moment - 60, moment + 60)
        found = json.loads(text)
        self.assertEqual((labels['kind'], found['source'], found['port'], found['category']), ('alert', '2001:db8::7', '', ''))

    def test_messages(self):
        for unit, text, expected in (
                ('ssh.service', 'Accepted publickey for kim from 2001:db8::7 port 50 ssh2', 'kim logged in from 2001:db8::7'),
                ('ssh.service', 'Invalid user my secret from 192.0.2.9 port 50', 'failed login from 192.0.2.9, no such user'),
                ('ssh.service', 'Failed password for invalid user my secret from 192.0.2.9 port 50 ssh2', None),
                ('frr.service', '%ADJCHANGE: neighbor 192.0.2.2(Unknown) in vrf default Up', 'BGP neighbour 192.0.2.2 up'),
                ('frr.service', '%ADJCHANGE: neighbor 192.0.2.2(x) in vrf default Down ', 'BGP neighbour 192.0.2.2 down'),
                ('ppp@pppoe0.service', 'Connection terminated.', 'pppoe0 disconnected'),
                ('openvpn@vtun10.service', '198.51.100.8:5 [kim] Peer Connection Initiated with [AF_INET]198.51.100.8:5',
                 'kim connected to vtun10'),
                ('cron.service', 'Accepted publickey for kim from 192.0.2.9 port 50', None)):
            with self.subTest(text):
                found = message(unit, text)
                self.assertEqual(found and found[2], expected)

    def test_collect(self):
        found = add(None, sent(), NOW)
        self.assertEqual(set(texts(found['events'])), {
            'admin logged in from 192.0.2.11', 'failed login from 203.0.113.99, no such user',
            'failed login as admin from 203.0.113.99', '203.0.113.99 shut out after attacks on SSH',
            'OSPF neighbour 192.0.2.250 on eth1 down', 'IPsec connection warehouse up', 'VRRP group OFFICE is now master',
            'eth2: cable or link lost', 'admin changed the config (cli): let the scanner in',
            'snmpd has logged errors', 'dhclient has logged errors'})
        self.assertEqual(sum(h['count'] for h in found['hours']), sum(b['count'] for b in found['blocked']))
        for secret in ('private', 'hunter2'):
            self.assertNotIn(secret, json.dumps(sent()))

    def test_spans_fit_together(self):
        run = router(build(HOME), NOW, hours=5)
        whole = journal.collect(run, NOW - 5 * HOUR, NOW)
        parts = [e for i in range(10) for e in journal.collect(run, NOW - 5 * HOUR + i * 1800, NOW - 5 * HOUR + (i + 1) * 1800)]
        self.assertEqual(parts, whole)

    def test_without_journal(self):
        with self.assertRaises(OSError):  # otherwise it would count as sent
            journal.collect(lambda *c: None, NOW - 60, NOW)


class Server(unittest.TestCase):
    def test_twice(self):
        found = sent()
        once = add(None, found, NOW)
        self.assertEqual(add(once, found, NOW), once)
        half = add(None, found[:len(found) // 2], NOW)  # as if there was no answer
        self.assertEqual(add(half, found, NOW)['hours'], once['hours'])

    def test_old_ones_go(self):
        log = add(None, sent(hours=72), NOW)
        self.assertEqual(add(log, [], NOW + KEEP + HOUR)['blocked'], [])
        self.assertEqual(add(None, sent(), NOW + KEEP + 3 * HOUR)['hours'], [])

    def test_new_devices(self):
        lease = {'address': '192.0.2.30', 'mac': '02:00:5e:00:53:01', 'name': 'tablet'}
        log = notice(None, [lease], [], NOW)
        self.assertEqual(log['events'], [])
        log = notice(log, [lease, {**lease, 'mac': '02:00:5e:00:53:02', 'name': ''}], [], NOW)
        self.assertEqual(texts(log['events']), ['new device without a name (02:00:5e:00:53:02) got 192.0.2.30'])
        log = add(log, sent(), NOW)
        self.assertEqual(notice(log, [], [], NOW)['devices'], log['devices'])  # it may come back

    def test_summary(self):
        log = add(None, sent(hours=72), NOW)
        leases = numbers(router(build(HOME), NOW))['leases']
        day, week = (summary(log, HOME, leases, d, NOW) for d in (1, 7))
        self.assertEqual(len(day['hours']), 24)
        self.assertGreater(len(week['hours']), 70)
        self.assertEqual({s['source']['text'][:10] for s in day['blocked']['sources']}, {'203.0.113.'})
        first = day['blocked']['inside'][0]
        self.assertEqual((first['source'], first['from'], first['to'], first['service'], first['ruleset']),
                         ({'text': '192.0.2.80', 'name': 'scanner'}, 'things', 'wan', 'tcp 443', 'THINGS-WAN'))
        self.assertIn('visitor-phone', [b['source']['name'] for b in day['blocked']['inside']])
        self.assertNotIn('service certbot failed: exit-code', texts(day['events']))
        self.assertIn('service certbot failed: exit-code', texts(week['events']))

    def test_cut_names(self):
        tree = config('firewall ipv4 name A-LONG-NAME-FOR-A-SET default-action drop\nfirewall ipv4 name X default-action drop')
        packet = blocked_packet('[ipv4-NAM-A-LONG-NAME-FOR-default-D]IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO=UDP DPT=1')
        log = {'time': NOW, 'hours': [], 'events': [], 'blocked': [
            {'hour': NOW // HOUR * HOUR, **packet, 'count': 1, 'first': NOW, 'last': NOW}]}
        self.assertEqual(summary(log, tree, [], 1, NOW)['blocked']['rules'][0]['ruleset'], 'A-LONG-NAME-FOR-A-SET')

    def test_store(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch('vyfocus.store.time.time', return_value=NOW):
            routers = Routers(folder)
            routers.add('gateway', HOME)
            store = routers.get('gateway')
            self.assertIsNone(store.events())
            store.add_events(sent())
            store.set_status(numbers(router(build(HOME), NOW)))
            self.assertGreater(len(store.events(7)['events']), 5)
