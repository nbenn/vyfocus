import asyncio
import json
import os
import sys
import tempfile
import time
import unittest

from test.fake_router import router
from test.helpers import ZONES, config, entries, numbers, rules
from vyfocus.check import check, locate
from vyfocus.config import ConfigError, load_file
from vyfocus.firewall import Firewall
from vyfocus.model import build
from vyfocus.store import Routers

try:
    from fastapi.testclient import TestClient
    from mcp import Client

    from vyfocus import assistant
    from vyfocus.server import create_app
except (ImportError, RuntimeError):
    assistant = None

ROOT = os.path.dirname(os.path.dirname(__file__))
OLD, NEW = (load_file(os.path.join(ROOT, 'examples', n)) for n in ('home.set', 'home-changed.set'))


class Check(unittest.TestCase):
    def test_example(self):
        for source, target, protocol, port, verdict, by in (
                ('192.0.2.70', '192.0.2.10', 'tcp', 445, 'drop', 'default action of THINGS-LAN'),
                ('192.0.2.80', '192.0.2.10', 'tcp', 445, 'accept', 'rule 10 of THINGS-LAN'),
                ('192.0.2.150', '203.0.113.99', 'tcp', 25, 'drop', 'rule 10 of GUEST-WAN'),
                ('192.0.2.150', '192.0.2.129', 'udp', 53, 'accept', 'rule 10 of SERVICES'),
                ('192.0.2.5', '198.51.100.10', 'ping', None, 'accept', 'rule 10 of TO-SERVERS')):
            with self.subTest(source=source, target=target, port=port):
                result = check(OLD, source, target, protocol, port)
                self.assertEqual((result['verdict'], result['parts'][0]['decided_by']), (verdict, by))
        self.assertEqual(check(OLD, '192.0.2.5', '198.51.100.10')['verdict'], 'depends')  # on the port

    def test_wrong_questions(self):
        for args in (('x', '192.0.2.1'), ('192.0.2.1', '2001:db8::1'), ('192.0.2.1', '192.0.2.2', 'nope'),
                     ('192.0.2.1', '192.0.2.2', 'tcp', 70000), ('192.0.2.1', '192.0.2.2', 'gre', 1)):
            with self.subTest(args), self.assertRaises(ConfigError):
                check(OLD, *args)

    def test_locate(self):
        cfg = config(ZONES, """
            interfaces ethernet eth3 address 192.0.2.128/25
            interfaces ethernet eth4 address 10.9.0.1/24
            interfaces ethernet eth4 disable
            protocols static route 10.0.0.0/8 next-hop 198.51.100.7
            protocols static route 10.1.0.0/16 interface eth1
            protocols static route 10.2.0.0/16 blackhole
            protocols static route 0.0.0.0/0 next-hop 203.0.113.1""")
        firewall = Firewall(cfg)
        import ipaddress
        for address, interface in (('192.0.2.9', 'eth1'), ('192.0.2.200', 'eth3'), ('192.0.2.1', ''),
                                   ('10.5.5.5', 'eth2'), ('10.1.1.1', 'eth1'), ('10.9.0.5', 'eth2'), ('8.8.8.8', 'eth0')):
            with self.subTest(address):
                self.assertEqual(locate(cfg, firewall, ipaddress.ip_address(address))[1], interface)
        with self.assertRaises(ConfigError):  # dropped by the routing, not on the internet
            locate(cfg, firewall, ipaddress.ip_address('10.2.0.1'))

    def test_port_forwarding(self):
        # Without a destination address in the rule, the router forwards the port whatever the address was
        self.assertEqual(check(OLD, '203.0.113.50', '198.51.100.10', 'tcp', 443)['verdict'], 'drop')  # nothing to translate
        for target in ('203.0.113.2', '192.0.2.10', '198.51.100.20'):
            with self.subTest(target):
                found = check(OLD, '203.0.113.50', target, 'tcp', 443)
                self.assertEqual((found['verdict'], found['to']['address']), ('accept', '198.51.100.10'))
                self.assertIn('destination NAT rule 10', found['notes'][0])
        self.assertEqual(check(OLD, '203.0.113.50', '192.0.2.10', 'tcp', 80)['verdict'], 'drop')
        self.assertEqual(check(OLD, '203.0.113.50', '192.0.2.10', 'tcp')['verdict'], 'depends')  # on the port
        self.assertEqual(check(OLD, '192.0.2.70', '192.0.2.10', 'tcp', 443)['verdict'], 'drop')  # not from the internet

        def ask(*lines, port=8443):
            nat = [f'nat destination rule {line}' for line in lines]
            return check(config(ZONES, rules('W', '10 action accept', '10 protocol tcp', '10 destination port 443',
                                             'default-action drop'), 'firewall zone dmz from wan firewall name W', *nat),
                         '203.0.113.50', '203.0.113.2', 'tcp', port)
        base = ('20 protocol tcp', '20 destination port 8443', '20 inbound-interface name eth0',
                '20 translation address 198.51.100.10', '20 translation port 443')
        self.assertEqual((ask(*base)['verdict'], ask(*base)['port']), ('accept', 443))
        self.assertEqual(ask(*base, port=443)['to']['address'], '203.0.113.2')
        self.assertEqual(ask(*base, '20 disable')['to']['address'], '203.0.113.2')
        self.assertEqual(ask(*base, '5 exclude', '5 source address 203.0.113.0/24')['to']['address'], '203.0.113.2')
        self.assertEqual(ask(*base, '5 source address 192.0.2.0/24', '5 exclude')['to']['address'], '198.51.100.10')
        self.assertEqual(ask(*base, '5 protocol tcp', '5 translation address 198.51.100.0/24')['verdict'], 'unclear')

    def test_blocked_replies(self):
        cfg = config(ZONES, rules('A', '10 action accept', 'default-action drop'), rules('B', 'default-action drop'),
                     'firewall zone dmz from lan firewall name A', 'firewall zone lan from dmz firewall name B')
        self.assertIn('the replies are blocked, so the connection does not work',
                      check(cfg, '192.0.2.10', '198.51.100.10', 'tcp', 80)['notes'])


@unittest.skipUnless(assistant, 'needs mcp and fastapi')
class Assistant(unittest.TestCase):
    def ask(self, source, *calls):
        async def run():
            async with Client(assistant.server(source)) as client:
                return [await client.call_tool(name, args) for name, args in calls]
        return asyncio.run(run())

    def test_tools(self):
        files = assistant.Files({'old': OLD, 'new': NEW})
        results = self.ask(
            files, ('list_routers', {}), ('overview', {'router': 'old'}),
            ('who_may_reach', {'router': 'old', 'source_zone': 'things', 'target_zone': 'lan'}),
            ('check_connection', {'router': 'old', 'source_address': '192.0.2.80', 'destination_address': '192.0.2.10',
                                  'port': 445}),
            ('search', {'router': 'old', 'text': 'GUEST-WAN 25'}),
            ('read_config', {'router': 'old', 'path': 'firewall ipv4 name GUEST-WAN'}),
            ('compare_configs', {'old_router': 'old', 'new_router': 'new'}))
        for r in results:
            self.assertFalse(r.is_error, r.content)
        routers, about, reach, may, found, part, changes = (r.structured_content for r in results)
        self.assertEqual([r['name'] for r in routers['result']], ['old', 'new'])
        self.assertIn('things', [z['name'] for z in about['zones']])
        self.assertEqual(reach['result'][0]['result'], 'some')
        self.assertEqual(may['verdict'], 'accept')
        self.assertTrue(found['result'] and all('GUEST-WAN' in x for x in found['result']))
        self.assertTrue(all(x.startswith('firewall ipv4 name GUEST-WAN ') for x in part['result']))
        self.assertIn('allows', changes['result'])

    def test_mistakes_are_explained(self):
        files = assistant.Files({'old': OLD, 'new': NEW})
        for call, text in ((('overview', {}), 'router is one of: old, new'),
                           (('who_may_reach', {'router': 'old', 'source_zone': 'x'}), 'zone is one of: '),
                           (('compare_configs', {'old_router': 'old'}), 'no older version')):
            result, = self.ask(files, call)
            self.assertTrue(result.is_error)
            self.assertIn(text, result.content[0].text)

    def test_stored(self):
        with tempfile.TemporaryDirectory() as folder:
            routers = Routers(folder)
            for tree in (OLD, NEW):
                routers.add('gateway', tree)
            ids = [v['id'] for v in routers.get('gateway').versions()]
            newest, first, wrong, evil = self.ask(
                assistant.Stored(routers), ('compare_configs', {}), ('read_config', {'path': 'system', 'version': ids[1]}),
                ('read_config', {'path': 'system', 'version': '../x'}), ('overview', {'router': '../x'}))
            self.assertIn('allows', newest.content[0].text)
            self.assertFalse(first.is_error)
            self.assertTrue(wrong.is_error and evil.is_error)

    def test_events(self):
        with tempfile.TemporaryDirectory() as folder:
            routers = Routers(folder)
            routers.add('gateway', OLD)
            nothing, = self.ask(assistant.Stored(routers), ('recent_events', {}))
            self.assertIn('not sent any events', nothing.content[0].text)
            run = router(build(OLD), hours=72)
            routers.get('gateway').set_status(numbers(run))
            routers.get('gateway').add_events(entries(run, int(time.time()), 72))
            everything, bad = self.ask(assistant.Stored(routers), ('recent_events', {'days': 7}),
                                       ('recent_events', {'only_problems': True}))
            self.assertIn('admin logged in from 192.0.2.11', everything.content[0].text)
            self.assertEqual({e['bad'] for e in bad.structured_content['events']}, {True})
            health, one, wrong = self.ask(assistant.Stored(routers), ('service_health', {}),
                                          ('about_device', {'address': '192.0.2.80'}), ('about_device', {'address': 'x'}))
            self.assertIn('the range of guest is nearly full', health.content[0].text)
            self.assertIn('tcp 445, from any, to 192.0.2.10 (nas)', one.content[0].text)
            self.assertTrue(wrong.is_error)

    def test_devices_of_a_file(self):
        health, all_of_them = self.ask(assistant.Files({'old': OLD}), ('service_health', {}), ('list_devices', {}))
        self.assertIn('unknown', health.content[0].text)
        self.assertIn('scanner', str(all_of_them.structured_content))

    def test_web(self):
        question = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                    'params': {'name': 'list_routers', 'arguments': {}}}
        accept = {'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-06-18'}
        with tempfile.TemporaryDirectory() as folder:
            Routers(folder).add('gateway', OLD)
            with TestClient(create_app(folder, token='send', mcp_token='ask')) as client:
                for token in ('', 'send', 'asks'):
                    self.assertEqual(client.post('/mcp', json=question, headers=accept | {
                        'Authorization': f'Bearer {token}'}).status_code, 401)
                answer = client.post('/mcp', json=question, headers=accept | {'Authorization': 'Bearer ask'})
                self.assertEqual(answer.status_code, 200, answer.text)
                self.assertIn('gateway', json.dumps(answer.json()))
                self.assertEqual(client.get('/healthz').status_code, 200)
                self.assertEqual(client.get('/nothing').status_code, 404)
            with TestClient(create_app(folder, token='send')) as client:  # off without a token
                self.assertEqual(client.post('/mcp', json=question, headers=accept).status_code, 404)

    def test_command(self):
        from mcp import StdioServerParameters
        async def run():
            command = StdioServerParameters(command=sys.executable, cwd=ROOT, args=[
                '-m', 'vyfocus', 'mcp', 'examples/home.set'])
            async with Client(command) as client:
                return [t.name for t in (await client.list_tools()).tools], await client.call_tool('overview', {})
        names, answer = asyncio.run(run())
        self.assertIn('check_connection', names)
        self.assertEqual(answer.structured_content['router'], 'home')
