import json
import os
import tempfile
import unittest

from test.fake_router import router
from vyfocus.config import ConfigError, load_file
from vyfocus.model import build
from vyfocus.status import clean, collect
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
        home, plain = (collect(router(build(t), 1_800_000_000)) for t in (HOME, PLAIN))
        self.assertEqual((home['version'], home['uptime']), ('2026.02', 1983600.12))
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
            found = {(r['family'], r['ruleset'], r['rule']) for r in collect(router(model))['rules']}
            expected = {(f, s['name'], n) for f in ('ipv4', 'ipv6') for s in model['access'][f]['rulesets'].values()
                        for n in ['default', *(r['number'] for r in s['rules'] if not r['disabled'])]}
            self.assertEqual(found, expected)

    def test_other_answers(self):
        self.assertEqual(collect(lambda *_: None), {})
        for answer in ('', 'no such thing', '{}', '[1]', '[{}]', 'null'):
            with self.subTest(answer):
                collect(lambda *_: answer)  # must not raise

    def test_clean(self):
        self.assertEqual(clean({'version': 'x' * 300, 'secret': 1, 'vrrp': [{'group': 'a', 'auth': 'b'}]}),
                         {'version': 'x' * 200, 'vrrp': [{'group': 'a'}]})
        for wrong in ([], 'x', {'version': 1}, {'vrrp': {}}, {'vrrp': ['x']}, {'uptime': True}, {'uptime': float('nan')},
                      {'disk': {'size': '1'}}):
            with self.subTest(wrong), self.assertRaises(ConfigError):
                clean(wrong)


@unittest.skipUnless(TestClient, 'needs fastapi')
class Upload(unittest.TestCase):
    def test_upload(self):
        with tempfile.TemporaryDirectory() as folder:
            Routers(folder).add('gateway', HOME)
            client = TestClient(create_app(folder, token='t'))
            auth = {'Authorization': 'Bearer t'}
            self.assertIsNone(client.get('/api/routers/gateway/status').json())
            self.assertIsNone(client.get('/api/routers/gateway/events').json())
            status = collect(router(build(HOME)))
            self.assertEqual(client.post('/api/status/gateway', json=status).status_code, 401)
            self.assertEqual(client.post('/api/status/other', json=status, headers=auth).status_code, 404)
            for wrong in ('x', '[]', '{"version": 1}', '[' * 100_000):
                self.assertEqual(client.post('/api/status/gateway', content=wrong, headers=auth).status_code, 400)
            self.assertEqual(client.post('/api/status/gateway', json=status | {'more': 1}, headers=auth).status_code, 200)
            kept = client.get('/api/routers/gateway/status').json()
            self.assertGreater(kept.pop('time'), 1_700_000_000)
            self.assertEqual(kept, {k: v for k, v in status.items() if k not in ('hours', 'blocked', 'events')})
            events = client.get('/api/routers/gateway/events?days=7').json()
            self.assertIn('admin logged in from 192.0.2.11', [e['text'] for e in events['events']])
            self.assertEqual(client.get('/api/routers/gateway/events?days=99').status_code, 400)
            services = client.get('/api/routers/gateway/services').json()
            self.assertIn(('BGP', 'problem'), [(s['name'], s['state']) for s in services])
            self.assertIn('tv', [d['name'] for d in client.get('/api/routers/gateway/devices').json()])
            self.assertEqual(client.get('/api/routers/gateway/devices/192.0.2.70').json()['groups'], ['CAST'])
            self.assertEqual(client.get('/api/routers/gateway/devices/x').status_code, 404)
            self.assertEqual(len(Routers(folder).get('gateway').versions()), 1)  # it is not a version of the config
