import json
import os
import tempfile
import time
import unittest

from test.fake_router import router
from test.helpers import numbers
from test.test_services import MORE
from vyfocus.config import ConfigError, load_file
from vyfocus.model import build
from vyfocus import receive
from vyfocus.exporter import cli, journal, metrics
from vyfocus.exporter.numbers import collect
from vyfocus.exporter.shape import SHAPE, clean
from vyfocus.store import Routers

try:
    from fastapi.testclient import TestClient

    from vyfocus.server import create_app
except (ImportError, RuntimeError):
    TestClient = None

EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'examples')
HOME, PLAIN = (load_file(os.path.join(EXAMPLES, n)) for n in ('home.set', 'no-zones.set'))


class Collect(unittest.TestCase):
    def test_all_parts(self):
        home, plain = (numbers(router(build(t), 1_800_000_000)) for t in (HOME, PLAIN))
        self.assertEqual((home['version'], home['uptime']), ('2026.02', 1983600.12))
        self.assertEqual((home['memory'], home['load'], home['cores']),
                         ({'total': 4_096_000_000, 'available': 2_662_400_000}, 0.4, 2))
        self.assertEqual({r['action'] for r in home['rules']}, {'accept'})
        self.assertEqual(home['disk'], {'size': 30_720_000_000, 'used': 6_246_400_000})
        self.assertIn('visitor-phone', [x['name'] for x in home['leases']])
        self.assertEqual(home['wireguard'][0]['handshake'], 1_799_999_930)
        self.assertEqual(home['wireguard'][1]['endpoint'], '')
        self.assertEqual(plain['ipsec'], [{'name': 'warehouse', 'up': True,
                                           'tunnels': [{'name': 'warehouse-vti', 'up': True}]}])
        self.assertEqual((plain['vrrp'][0]['group'], plain['vrrp'][0]['state']), ('OFFICE', 'master'))
        self.assertNotIn('private', json.dumps([home, plain]))

    def test_every_rule_has_its_counter(self):
        for tree in (HOME, PLAIN):
            model = build(tree)
            found = {(r['family'], r['ruleset'], r['rule']) for r in numbers(router(model))['rules']}
            expected = {(f, s['name'], n) for f in ('ipv4', 'ipv6') for s in model['access'][f]['rulesets'].values()
                        for n in ['default', *(r['number'] for r in s['rules'] if not r['disabled'])]}
            self.assertEqual(found, expected)

    def test_other_answers(self):
        self.assertEqual(collect(lambda *_: None), ({}, []))
        for answer in ('', 'no such thing', '{}', '[1]', '[{}]', 'null'):
            with self.subTest(answer):
                collect(lambda *_: answer)  # must not raise

    def test_clean(self):
        self.assertEqual(clean({'version': 'x' * 300, 'secret': 1, 'vrrp': [{'group': 'a', 'auth': 'b'}]}, SHAPE),
                         {'version': 'x' * 200, 'vrrp': [{'group': 'a'}]})
        for wrong in ([], 'x', {'version': 1}, {'vrrp': {}}, {'vrrp': ['x']}, {'uptime': True}, {'uptime': float('nan')},
                      {'disk': {'size': '1'}}):
            with self.subTest(wrong), self.assertRaises(ConfigError):
                clean(wrong, SHAPE)


class Metrics(unittest.TestCase):
    def test_for_node_exporter(self):
        """Without devices and people"""
        for tree in (HOME, PLAIN):
            found = numbers(router(build(tree)))
            text = metrics.write(found, ['dns'], {'seconds': 1.5, 'cpu': 0.25}, personal=False)
            for private in ('visitor-phone', '02:00:5e', '198.51.100.77', 'kim'):
                self.assertNotIn(private, text)
            self.assertIn('vyos_exporter_collector_success{collector="dns"} 0\n', text)
            self.assertIn('vyos_exporter_cpu_seconds_total 0.25\n', text)
            series = [line.rpartition(' ')[0] for line in text.splitlines() if line[0] != '#']
            self.assertEqual(len(series), len(set(series)))  # node_exporter refuses the file otherwise

    @unittest.skipUnless(TestClient, 'needs prometheus_client')
    def test_there_and_back(self):
        for tree in (HOME, PLAIN, MORE):
            found = numbers(router(build(tree)))
            self.assertEqual(receive.numbers(metrics.write(found)), found)
        odd = {'leases': [{'address': '192.0.2.1', 'name': 'a"b\\n,}\n', 'mac': '', 'pool': '', 'end': 5}], 'wireguard': []}
        self.assertEqual(receive.numbers(metrics.write(odd)), odd)
        self.assertEqual(receive.numbers(''), {})


@unittest.skipUnless(TestClient, 'needs fastapi')
class Upload(unittest.TestCase):
    def test_upload(self):
        with tempfile.TemporaryDirectory() as folder:
            Routers(folder).add('gateway', HOME)
            client = TestClient(create_app(folder, token='t'))
            auth = {'Authorization': 'Bearer t'}
            self.assertIsNone(client.get('/api/routers/gateway/status').json())
            self.assertIsNone(client.get('/api/routers/gateway/events').json())
            now = int(time.time())
            run = router(build(HOME), now)
            status, path = numbers(run), '/metrics/job/vyos/instance/'
            text = metrics.write(status)
            self.assertEqual(client.put(path + 'gateway', content=text).status_code, 401)
            self.assertEqual(client.put(path + 'other', content=text, headers=auth).status_code, 404)
            for wrong in ('x{', 'x y z', 'vyos_uptime_seconds NaN\n'):
                self.assertEqual(client.put(path + 'gateway', content=wrong, headers=auth).status_code, 400, wrong)
            answer = client.put(path + 'gateway', content=text + 'other 1\n', headers=auth)
            self.assertEqual((answer.status_code, answer.headers.get(metrics.INTERVAL)), (202, None))
            self.assertIsNone(client.get('/api/routers/gateway/live').json())  # only one sample
            later = metrics.write({**status, 'uptime': status['uptime'] + 2})
            self.assertEqual(client.put(path + 'gateway', content=later, headers=auth).headers[metrics.INTERVAL], '2')
            self.assertEqual(client.get('/api/routers/gateway/live').json()['interfaces']['eth0'], {'rx': [0], 'tx': [0]})
            self.assertEqual(client.get('/api/routers/other/live').status_code, 404)
            client.put(path + 'gateway', content=text, headers=auth)
            kept = client.get('/api/routers/gateway/status').json()
            self.assertGreater(kept.pop('time'), 1_700_000_000)
            self.assertEqual(kept, status)
            loki, pushed = '/loki/api/v1/push', cli.streams(journal.collect(run, now - 3600, now), 'gateway')
            self.assertEqual(client.post(loki, content=pushed).status_code, 401)
            self.assertEqual(client.post(loki, content=pushed, auth=('any', 'wrong')).status_code, 401)
            for wrong in ('x', '[]', '{"streams": [{}]}', '{"streams": [{"stream": {}, "values": []}]}', '[' * 100_000):
                self.assertEqual(client.post(loki, content=wrong, headers=auth).status_code, 400, wrong[:50])
            self.assertEqual(client.post(loki, content=cli.streams([], 'x'), headers=auth).status_code, 204)
            self.assertEqual(client.post(loki, content=pushed.replace('gateway', 'other'), headers=auth).status_code, 404)
            self.assertEqual(client.post(loki, content=pushed, auth=('any', 't')).status_code, 204)
            events = client.get('/api/routers/gateway/events?days=7').json()
            self.assertIn('admin logged in from 192.0.2.11', [e['text'] for e in events['events']])
            self.assertEqual(client.get('/api/routers/gateway/events?days=99').status_code, 400)
            services = client.get('/api/routers/gateway/services').json()
            self.assertIn(('BGP', 'problem'), [(s['name'], s['state']) for s in services])
            self.assertIn('tv', [d['name'] for d in client.get('/api/routers/gateway/devices').json()])
            self.assertEqual(client.get('/api/routers/gateway/devices/192.0.2.70').json()['groups'], ['CAST'])
            self.assertEqual(client.get('/api/routers/gateway/devices/x').status_code, 404)
            self.assertEqual(len(Routers(folder).get('gateway').versions()), 1)  # it is not a version of the config
