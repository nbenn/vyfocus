"""The exporter and vyfocus with a real Prometheus, Loki and node-exporter, and an invented router.

    python3 -m unittest -v test.integration.stack_test

Needs Docker on Linux and the packages of `.[test]`.
"""
import json
import os
import tempfile
import time
import unittest

from fastapi.testclient import TestClient

from test.fake_router import router
from test.integration.stack import LOKI_URL, NODE, PROMETHEUS_URL, Stack, answers, wait
from vyfocus.config import load_file
from vyfocus.exporter import cli, journal, numbers
from vyfocus.model import build
from vyfocus.server import create_app
from vyfocus.stats import SINGLE, Prometheus

HOME = load_file(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'examples', 'home.set'))


class WithStack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = cls.enterClassContext(tempfile.TemporaryDirectory())
        os.chmod(cls.folder, 0o755)  # the containers have other users
        cls.textfile = os.path.join(cls.folder, 'collector')
        os.mkdir(cls.textfile)
        cls.stack = cls.enterClassContext(Stack(cls.folder, {'node': ('127.0.0.1:9100', 'gateway')}))
        cls.stack.run('node', NODE, '--path.rootfs=/host', '--collector.textfile.directory=/collector', '--web.listen-address=127.0.0.1:9100',
                      options=('--pid', 'host', '--volume', '/:/host:ro', '--volume', f'{cls.textfile}:/collector:ro'))

    def once(self, name, answer, now):
        return cli.once({'name': name, 'textfile': self.textfile, 'state': os.path.join(self.folder, name),
                         'loki': {'url': LOKI_URL}}, answer, now)

    def sent(self, answer, since, until):
        """The same as Loki should have"""
        return [(labels['kind'], t * 1000, text) for t, labels, text in journal.collect(answer, since, until)]

    def in_loki(self, name):
        return [e[1:] for e in self.stack.loki(f'{{host="{name}"}}')]

    def arrive(self, name, expected):
        end = time.time() + 30
        while len(self.in_loki(name)) < len(expected) and time.time() < end:
            time.sleep(1)
        self.assertCountEqual(self.in_loki(name), expected)

    def test_events_in_loki(self):
        now = int(time.time())
        answer = router(build(HOME), now, hours=3)
        self.assertEqual(self.once('one', answer, now), [])
        expected = self.sent(answer, now - 86400, now - cli.LATE)
        self.assertGreater(len(expected), 100)
        self.arrive('one', expected)
        self.assertEqual(self.once('one', answer, now), [])
        self.assertCountEqual(self.in_loki('one'), expected)

    def test_loki_is_down(self):
        now = int(time.time())
        answer = router(build(HOME), now, hours=3)
        self.assertEqual(self.once('two', answer, now - 7200), [])
        self.arrive('two', self.sent(answer, now - 7200 - 86400, now - 7200 - cli.LATE))
        self.stack.stop('loki')
        try:
            problem, = self.once('two', answer, now - 3600)
            self.assertIn(LOKI_URL, str(problem))
            self.assertIn('vyos.prom', os.listdir(self.textfile))  # the numbers don't need Loki
        finally:
            self.stack.start('loki')
        # It is ready before it takes events
        wait(lambda: not self.once('two', answer, now), 'Loki to take the events')
        expected = self.sent(answer, now - 7200 - 86400, now - cli.LATE)
        self.arrive('two', expected)

    def test_numbers_in_prometheus(self):
        now = int(time.time())
        answer = router(build(HOME), now)
        self.once('three', answer, now)
        ask = self.stack.prometheus
        wait(lambda: ask('vyos_system_info'), 'the numbers')
        self.assertEqual({r['value'][1] for r in ask('node_textfile_scrape_error')}, {'0'})
        rules = {(r['metric']['family'], r['metric']['ruleset'], r['metric']['rule']): int(r['value'][1])
                 for r in ask('vyos_firewall_rule_packets_total')}
        self.assertEqual(rules, {(r['family'], r['ruleset'], r['rule']): r['packets'] for r in numbers.collect(answer)[0]['rules']})
        self.assertEqual(ask('vyos_dhcp_lease_info'), [])

    def test_vyfocus_asks_prometheus(self):
        found = Prometheus(PROMETHEUS_URL, 'node="{router}"').router('gateway', only=False)

        def complete():
            now = found.now()
            return now if all(now[k] is not None for k in SINGLE if not k.startswith('connections')) and now['rx'] else None
        now = wait(complete, 'all live numbers')
        self.assertEqual(now['cores'], os.cpu_count())
        self.assertTrue(0 <= now['cpu'] <= 100 and 0 < now['memory_used'] < now['memory_total'] and now['uptime'] > 0, now)
        # The graph has a point for each full minute
        wait(lambda: found.traffic('1h', time.time())['interfaces'], 'the first point of the graph')
        self.assertEqual(len(found.traffic('1h', time.time())['times']), 61)
        self.assertIsNone(Prometheus(PROMETHEUS_URL, 'node="other"').now()['cores'])

    def test_prometheus_is_down(self):
        """Only the live numbers are missing"""
        with tempfile.TemporaryDirectory() as data:
            web = TestClient(create_app(data, 't', Prometheus(PROMETHEUS_URL, 'node="{router}"')))
            web.post('/api/config/gateway', content=json.dumps(HOME), headers={'Authorization': 'Bearer t'}).raise_for_status()
            web.get('/api/routers/gateway/stats').raise_for_status()
            self.stack.stop('prometheus')
            try:
                self.assertFalse(answers(f'{PROMETHEUS_URL}/-/ready'))
                self.assertEqual(web.get('/api/routers/gateway/stats').status_code, 502)
                self.assertIn('does not answer', web.get('/api/routers/gateway/stats').json()['detail'])
                for page in ('services', 'devices', 'events', 'status'):
                    self.assertEqual(web.get(f'/api/routers/gateway/{page}').status_code, 200, page)
            finally:
                self.stack.start('prometheus')
            without = TestClient(create_app(data, 't'))
            self.assertFalse(without.get('/api/routers').json()['stats'])
            self.assertEqual(without.get('/api/routers/gateway/services').status_code, 200)


if __name__ == '__main__':
    unittest.main()
