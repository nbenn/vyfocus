import json
import os
import tempfile
import threading
import unittest
from unittest import mock

from test import fake_prometheus
from vyfocus import report
from vyfocus.config import ConfigError, load_file
from vyfocus.stats import Prometheus, StatsError
from vyfocus.store import Routers, Store

try:
    from fastapi.testclient import TestClient

    from vyfocus.server import create_app
except (ImportError, RuntimeError):  # the core works without these
    TestClient = None

EXAMPLES = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'examples')
OLD, NEW = (os.path.join(EXAMPLES, n) for n in ('home.set', 'home-changed.set'))
PAGE = '<html><body><!--data--></body></html>'


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class WithPrometheus(unittest.TestCase):
    def setUp(self):
        self.fake = fake_prometheus.serve()
        threading.Thread(target=self.fake.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.fake.server_close)
        self.addCleanup(self.fake.shutdown)
        self.prometheus = Prometheus(f'http://127.0.0.1:{self.fake.server_address[1]}/', '{node="gateway"}')


class Stats(WithPrometheus):
    def test_now(self):
        now = self.prometheus.now()
        self.assertEqual(now['cores'], 4)
        self.assertEqual(now['cpu'], 7.4)
        self.assertEqual(now['connections'], 1843)
        self.assertEqual(now['connections_max'], 262144)
        self.assertLess(now['memory_used'], now['memory_total'])
        self.assertIn('eth0', now['rx'])
        self.assertEqual(now['bgp_up']['198.51.100.11'], 1)

    def test_traffic(self):
        for span, points in (('1h', 61), ('7d', 85)):
            traffic = self.prometheus.traffic(span, 1_800_000_000)
            self.assertEqual(len(traffic['times']), points)
            self.assertEqual(len(traffic['interfaces']['eth0']['rx']), points)
            self.assertNotIn(None, traffic['interfaces']['eth0']['tx'])

    def test_without_labels(self):
        ask = Prometheus('http://192.0.2.1')._query
        self.assertEqual(ask('a{} - b{mode="idle"}'), 'a{} - b{mode="idle"}')

    def test_routers(self):
        both = Prometheus(self.prometheus.url, 'node="{router}"')
        self.assertEqual(both.router('gateway', only=False).now()['connections'], 1843)
        self.assertEqual(both.router('gateway2', only=False).now()['connections'], 184)
        self.assertIsNone(both.router('other', only=False).now()['uptime'])
        self.assertEqual(self.prometheus.router('any', only=True).now()['cores'], 4)
        with self.assertRaises(StatsError):  # both would show the numbers of the same router
            self.prometheus.router('gateway2', only=False)

    def test_problems_do_not_show_the_address(self):
        self.fake.broken = True
        with self.assertRaises(StatsError) as e:
            self.prometheus.now()
        self.assertNotIn('127.0.0.1', str(e.exception))


class History(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.store = folder.name, Store(folder.name)

    def test_only_changes_are_stored(self):
        first, new = self.store.add(load_file(OLD))
        self.assertTrue(new)
        self.assertEqual(self.store.add(load_file(OLD)), (first, False))
        second, new = self.store.add(load_file(NEW))
        self.assertTrue(new)
        self.assertEqual([v['id'] for v in self.store.versions()], [second, first])
        self.assertEqual(self.store.load(first), load_file(OLD))

    def test_unknown_versions(self):
        for name in ('../secret', '', '1234567890-000000000000'):
            self.assertIsNone(self.store.load(name))

    def test_routers(self):
        routers = Routers(self.folder)
        first, _ = routers.add('b', load_file(OLD))
        self.assertEqual(routers.add('a.example', load_file(OLD))[1], True)
        self.assertEqual(routers.names(), ['a.example', 'b'])
        self.assertEqual([v['id'] for v in routers.get('b').versions()], [first])
        for name in ('', '.', '..', '../b', 'a/b', '.hidden', 'a"', 'a b', 'a\n', 'x' * 64):
            self.assertRaises(ConfigError, routers.add, name, {})
            self.assertIsNone(routers.get(name))
        os.makedirs(os.path.join(self.folder, 'empty'))
        self.assertIsNone(routers.get('empty'))
        self.assertEqual(sorted(os.listdir(self.folder)), ['a.example', 'b', 'empty'])

    def test_secrets_never_reach_the_disk(self):
        version, _ = self.store.add({'system': {'login': {'user': {'a': {'authentication': {
            'plaintext-password': {'hunter2': {}}}}}}}})
        self.assertNotIn('hunter2', read(os.path.join(self.folder, version + '.json')))


class Html(unittest.TestCase):
    def test_data_cannot_break_out(self):
        with mock.patch.object(report, 'page', return_value=PAGE):
            text = report.html({'system': {'host-name': {'</script><script>alert(1)</script>': {}}}})
        self.assertEqual(text.count('<script'), 1)
        data = text.split('application/json">')[1].split('</script>')[0]
        self.assertEqual(json.loads(data)['host'], '</script><script>alert(1)</script>')

    def test_page_not_built(self):
        with mock.patch('pkgutil.get_data', side_effect=FileNotFoundError):
            self.assertRaises(ConfigError, report.html, {})


@unittest.skipIf(TestClient is None, 'needs fastapi and httpx')
class Web(WithPrometheus):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.web = TestClient(create_app(self.folder, 'token', self.prometheus))

    def send(self, text, token='token', router='gateway'):
        return self.web.post('/api/config/' + router, content=text, headers={'Authorization': f'Bearer {token}'})

    def test_history(self):
        self.assertEqual(self.web.get('/api/routers').json(), {'routers': [], 'stats': True, 'user': None})
        old = self.send(read(OLD)).json()
        self.assertTrue(old['new'])
        self.assertFalse(self.send(read(OLD)).json()['new'])
        new = self.send(read(NEW)).json()
        self.assertEqual([v['id'] for v in self.web.get('/api/routers').json()['routers'][0]['versions']],
                         [new['id'], old['id']])
        self.assertEqual(self.web.get('/api/routers/gateway/versions/' + old['id']).json()['host'], 'gateway')
        self.assertTrue(self.compare('gateway/' + old['id'], 'gateway/' + new['id']).json()['allows'])
        self.assertEqual(self.web.get('/api/routers/gateway/versions/nothing').status_code, 404)
        self.assertEqual(self.web.get('/api/routers/other/versions/' + old['id']).status_code, 404)
        for name in ('x', '', 'gateway/x', 'other/' + old['id']):
            self.assertEqual(self.compare(name, 'gateway/' + new['id']).status_code, 404, name)

    def compare(self, old, new):
        return self.web.get('/api/compare', params={'old': old, 'new': new})

    def test_several_routers(self):
        one = self.send(read(OLD)).json()['id']
        two = self.send(read(NEW), router='gateway2').json()['id']
        found = self.web.get('/api/routers').json()['routers']
        self.assertEqual([(r['name'], [v['id'] for v in r['versions']]) for r in found],
                         [('gateway', [one]), ('gateway2', [two])])
        self.assertTrue(self.compare('gateway/' + one, 'gateway2/' + two).json()['allows'])
        # These labels select one fixed router
        answer = self.web.get('/api/routers/gateway2/stats')
        self.assertEqual(answer.status_code, 502)
        self.assertIn('{router}', answer.json()['detail'])
        web = TestClient(create_app(self.folder, '', Prometheus(self.prometheus.url, 'node="{router}"')))
        self.assertEqual(web.get('/api/routers/gateway2/stats').json()['connections'], 184)
        self.assertEqual(web.get('/api/routers/other/stats').status_code, 404)

    def test_uploads_need_the_token(self):
        self.assertEqual(self.send(read(OLD), 'wrong').status_code, 401)
        self.assertEqual(self.web.post('/api/config/gateway', content='x').status_code, 401)
        off = TestClient(create_app(self.folder))
        self.assertEqual(off.post('/api/config/gateway', content='x', headers={'Authorization': 'Bearer '}).status_code, 403)
        self.assertEqual(self.web.get('/api/routers').json()['routers'], [])

    def test_bad_uploads(self):
        for text in ('', '{"a": ', b'\xff\xfe', 'set interfaces "x'):
            self.assertEqual(self.send(text).status_code, 400, text)
        self.assertEqual(self.send('x' * 5_000_001).status_code, 413)
        self.assertEqual(self.send(read(OLD), router='a%20b').status_code, 400)
        self.assertEqual(self.web.get('/api/routers').json()['routers'], [])

    def test_stats(self):
        self.assertEqual(self.web.get('/api/routers/gateway/stats').status_code, 404)
        self.send(read(OLD))
        self.assertEqual(self.web.get('/api/routers/gateway/stats').json()['cores'], 4)
        self.assertEqual(len(self.web.get('/api/routers/gateway/traffic?span=6h').json()['times']), 73)
        self.assertEqual(self.web.get('/api/routers/gateway/traffic?span=5y').status_code, 400)
        self.fake.broken = True
        self.assertEqual(self.web.get('/api/routers/gateway/stats').status_code, 502)
        self.assertEqual(TestClient(create_app(self.folder)).get('/api/routers/gateway/stats').status_code, 404)

    def test_page(self):
        with mock.patch('vyfocus.server.page', return_value=PAGE):
            answer = self.web.get('/')
        self.assertEqual(answer.status_code, 200)
        self.assertIn("default-src 'none'", answer.headers['Content-Security-Policy'])


if __name__ == '__main__':
    unittest.main()
