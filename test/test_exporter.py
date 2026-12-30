import http.server
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

from test.fake_router import router
from vyfocus.config import ConfigError, load_file
from vyfocus.exporter import alone, cli, numbers
from vyfocus.model import build

HOME = load_file(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'examples', 'home.set'))
NOW = 1_800_000_000


class Target(http.server.BaseHTTPRequestHandler):
    """Stands in for vyfocus or Loki"""

    def handle_any(self):
        text = self.rfile.read(int(self.headers['Content-Length'])).decode()
        status = self.server.answers.get(self.path, 204)
        if status == 204:
            self.server.got.append((self.command, self.path, dict(self.headers), text))
        self.send_response(status)
        self.send_header('Content-Length', '0')
        if self.server.often:
            self.send_header('X-Vyfocus-Interval', self.server.often)
        self.end_headers()

    do_POST = do_PUT = handle_any

    def log_message(self, *_):
        pass


class Exporter(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.vyfocus, self.loki = self.serve(), self.serve()
        self.options = {'name': 'gateway', 'textfile': self.folder, 'state': os.path.join(self.folder, 'state'),
                        'vyfocus': {'url': self.url(self.vyfocus), 'token': 't'},
                        'loki': {'url': self.url(self.loki) + '/', 'user': 'u', 'password': 'p', 'tenant': 'home'}}

    def serve(self):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Target)
        server.got, server.answers, server.often = [], {}, ''
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    @staticmethod
    def url(server):
        return f'http://127.0.0.1:{server.server_address[1]}'

    def once(self, now=NOW, commit='x'):
        return cli.once(self.options, self.answers(commit), now)

    def answers(self, commit='x'):
        answer = router(build(HOME), NOW, hours=30)
        self.asked = []

        def run(*command):
            self.asked.append(' '.join(command))
            if 'configuration' in command:
                return json.dumps({'system': {'login': {'user': {'a': {'plaintext-password': 'hunter2'}}}}})
            return f'|{NOW - 7000}|admin|cli|{commit}|\n' if 'commits' in command[-1] else answer(*command)
        return run

    @staticmethod
    def events(server):
        return [(stream['stream']['kind'], *value) for _, path, _, text in server.got if path.endswith('/push')
                for stream in json.loads(text)['streams'] for value in stream['values']]

    @staticmethod
    def configs(server):
        return [text for _, path, _, text in server.got if path == '/api/config/gateway']

    def test_everything(self):
        self.assertEqual(self.once(), [])
        self.assertEqual([(m, p) for m, p, _, _ in self.vyfocus.got][:2],
                         [('POST', '/api/config/gateway'), ('PUT', '/metrics/job/vyos/instance/gateway')])
        self.assertEqual({h['Authorization'] for _, _, h, _ in self.vyfocus.got}, {'Bearer t'})
        self.assertEqual({(h['Authorization'], h['X-Scope-Orgid']) for _, _, h, _ in self.loki.got}, {('Basic dTpw', 'home')})
        self.assertEqual({p for _, p, _, _ in self.loki.got}, {'/loki/api/v1/push'})
        self.assertGreater(len(self.events(self.loki)), 100)
        self.assertEqual(self.events(self.vyfocus), self.events(self.loki))
        self.assertNotIn('hunter2', str(self.vyfocus.got + self.loki.got))
        with open(os.path.join(self.folder, 'vyos.prom'), encoding='utf-8') as f:
            text = f.read()
        self.assertIn('vyos_system_info{version="2026.02"} 1\n', text)
        self.assertNotIn('visitor-phone', text)

    def test_only_what_is_new(self):
        self.once()
        before = self.events(self.loki)
        self.once()
        self.assertEqual(self.events(self.loki), before)
        self.assertEqual(len(self.configs(self.vyfocus)), 1)
        self.once(commit='y')
        self.assertEqual(len(self.configs(self.vyfocus)), 2)

    def test_outage(self):
        """Each target gets everything once, whatever happens to the other one"""
        self.vyfocus.answers = dict.fromkeys(('/api/config/gateway', '/metrics/job/vyos/instance/gateway', '/loki/api/v1/push'), 503)
        self.assertEqual(len(self.once(NOW - 7200)), 1)
        self.assertEqual((self.vyfocus.got, len(self.once(NOW - 3600))), ([], 1))
        self.vyfocus.answers = {}
        self.assertEqual(self.once(), [])
        self.assertEqual(len(self.configs(self.vyfocus)), 1)
        a, b = self.events(self.vyfocus), self.events(self.loki)
        self.assertEqual(len(b), len(set(b)))
        self.assertLessEqual(set(b) - set(a), {e for e in b if int(e[1]) < (NOW - 86400) * 10**9})

    def test_long_outage(self):
        """A bit in every run"""
        state = cli.State(self.options['state'])
        state.set(events={self.options['loki']['url']: NOW - 30 * 3600})
        state.save()
        self.once()
        self.assertLess(max(int(e[1]) for e in self.events(self.loki)), (NOW - 5 * 3600) * 10**9)
        self.once()
        self.assertGreater(max(int(e[1]) for e in self.events(self.loki)), (NOW - 3600) * 10**9)

    def test_refused(self):
        """What Loki will never take must not block the rest"""
        self.loki.answers = {'/loki/api/v1/push': 400}
        self.assertEqual(len(self.once()), 1)
        self.loki.answers = {}
        self.assertEqual(self.once(), [])
        self.assertEqual(self.events(self.loki), [])

    def test_vyfocus_lost_its_data(self):
        self.once()
        self.vyfocus.answers = {'/metrics/job/vyos/instance/gateway': 404}
        self.once()
        self.vyfocus.answers = {}
        self.once()
        self.assertEqual(len(self.configs(self.vyfocus)), 2)

    def test_rounds(self):
        """Most rounds start none of the slow scripts of VyOS"""
        clock = self.enterContext(mock.patch('vyfocus.exporter.cli.time.monotonic', return_value=1000))
        exporter = cli.Exporter(self.options, self.answers())

        def slow(seconds, now):
            clock.return_value += seconds
            self.asked.clear()
            self.assertEqual(exporter.round(now), [])
            self.assertIn('nft -j -t list table ip vyos_filter', self.asked)
            return any(numbers.OP_MODE in c or 'systemctl' in c for c in self.asked)
        self.assertTrue(slow(0, NOW - 700))
        whole = exporter.found[0]
        self.assertFalse(slow(10, NOW - 690))  # a change must not cause one at once, there could be many
        self.assertEqual(exporter.found[0], whole)
        self.assertTrue(slow(60, NOW - 630))   # there have been events of the kind connection in the first round
        self.assertFalse(slow(60, NOW - 625))
        self.assertTrue(slow(240, NOW - 620))

    def test_nothing_there(self):
        """What isn't in use is only looked for in the slow round"""
        found = {'units': [], 'neighbors': [], 'uptime': 1, 'version': '1'}
        asked = []
        after, failed = numbers.collect(lambda *c: asked.append(c), (found, ['dns']))
        self.assertEqual((asked, after, failed), ([('cat', '/proc/uptime')], {'units': [], 'neighbors': [], 'version': '1'}, ['dns']))

    def test_pause(self):
        """What doesn't answer is left alone for a minute, the other one is not affected"""
        clock = self.enterContext(mock.patch('vyfocus.exporter.cli.time.monotonic', return_value=1000))
        exporter = cli.Exporter(self.options, self.answers())
        self.loki.answers = {'/loki/api/v1/push': 503}
        self.assertEqual(len(exporter.round(NOW - 100)), 1)
        self.loki.answers, before = {}, len(self.vyfocus.got)
        clock.return_value += 10
        self.assertEqual((exporter.round(NOW - 90), self.loki.got), ([], []))
        self.assertGreater(len(self.vyfocus.got), before)
        clock.return_value += 60
        self.assertEqual(exporter.round(NOW - 30), [])
        self.assertGreater(len(self.events(self.loki)), 100)

    def test_pause_ends_within_a_round(self):
        """The config goes first, then the numbers"""
        clock = self.enterContext(mock.patch('vyfocus.exporter.cli.time.monotonic', return_value=1000))
        answer = self.answers()

        def slow(*command):
            clock.return_value += command[0] == 'nft'
            return answer(*command)
        exporter = cli.Exporter(self.options, slow)
        exporter.paused = {self.options['vyfocus']['url']: 1001}
        exporter.round(NOW)
        self.assertEqual(self.vyfocus.got, [])
        exporter.round(NOW)
        self.assertEqual([m for m, *_ in self.vyfocus.got][:2], ['POST', 'PUT'])

    def test_live(self):
        """While somebody looks: only a few numbers, only to vyfocus"""
        exporter = cli.Exporter(self.options, self.answers())
        exporter.round(NOW)
        self.assertIsNone(exporter.often)
        self.vyfocus.often = '2'
        exporter.round(NOW)
        self.assertEqual(exporter.often, 2)
        self.asked.clear()
        self.vyfocus.got.clear()
        self.loki.got.clear()
        self.assertEqual(exporter.live(), [])
        self.assertEqual({c.split()[0] for c in self.asked}, {'cat', 'nft'})
        self.assertEqual(([m for m, *_ in self.vyfocus.got], self.loki.got), (['PUT'], []))
        self.assertIn('vyos_dhcp_lease_info', self.vyfocus.got[0][3])  # the others as they were
        for answer in ('', 'x', '-1'):
            self.vyfocus.often = answer
            exporter.live()
            self.assertIsNone(exporter.often)
        self.vyfocus.often, self.vyfocus.answers = '2', {'/metrics/job/vyos/instance/gateway': 503}
        self.assertEqual((len(exporter.live()), exporter.often), (1, None))

    def test_live_rounds(self):
        """Between two whole rounds, as many as fit"""
        now, done, wanted = [0], [], iter([True, True, False])

        def whole(exporter):
            done.append(('whole', now[0]))
            exporter.often = 2 if len(done) == 1 else None
            return []

        def live(exporter):
            done.append(('live', now[0]))
            return []
        with mock.patch.object(cli.Exporter, 'round', whole), mock.patch.object(cli.Exporter, 'live', live), \
                mock.patch('vyfocus.exporter.cli.time.monotonic', lambda: now[0]), \
                mock.patch('vyfocus.exporter.cli.time.sleep', lambda s: now.__setitem__(0, now[0] + s)):
            cli.stay({**self.options, 'interval': 10}, [], wanted.__next__)
        self.assertEqual(done, [('whole', 0), ('live', 2), ('live', 4), ('live', 6), ('live', 8), ('whole', 10)])

    def test_stays(self):
        file = os.path.join(self.folder, 'settings')
        for wanted, change, rounds in (([True, True, False], None, 2), ([True] * 9, 3, 3)):
            with open(file, 'w', encoding='utf-8') as f:
                f.write('x')
            done = []

            def one_round(_, now=None):
                done.append(now)
                if len(done) == change:
                    with open(file, 'a', encoding='utf-8') as f:
                        f.write('y')
                return []
            with self.subTest(rounds), mock.patch.object(cli.Exporter, 'round', one_round), mock.patch('time.sleep'):
                cli.stay({**self.options, 'interval': 1}, [file], iter(wanted).__next__)
                self.assertEqual(len(done), rounds)

    def test_only_one(self):
        path = os.path.join(self.folder, 'lock')
        with alone.lock(path):
            os.utime(path, (0, 0))
            self.assertFalse(alone.wanted(path))
            self.assertIsNone(alone.lock(path))
            self.assertTrue(alone.wanted(path))
        alone.lock(path).close()

    def test_without_process(self):
        self.assertIn('def run(', numbers.run('cat', numbers.__file__))
        self.assertIsNone(numbers.run('cat', '/nowhere'))
        self.assertIsNone(numbers.run('kea', '4', 'config-get'))

    def test_settings(self):
        path = os.path.join(self.folder, 'x.toml')
        self.assertEqual(cli.settings(path)['state'], cli.STATE)
        for text in ('x', 'nam = "a"', 'name = 1', 'vyfocus = "a"', 'interval = 0', 'interval = 600', '[loki]', '[loki]\nurl = "ftp://x"', '[vyfocus]\nurl = "http://x"\nuser = "a"'):
            with open(path, 'w', encoding='utf-8') as f:
                f.write(text)
            with self.subTest(text), self.assertRaises(ConfigError):
                cli.settings(path)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('name = "a"\n[vyfocus]\nurl = "https://vyfocus.home.example"\ntoken = "t"\n')
        self.assertEqual(cli.settings(path)['name'], 'a')

    def test_command(self):
        with mock.patch('vyfocus.exporter.cli._tell') as said:
            self.assertEqual(cli.main(['--settings', '/nowhere.toml', 'config']), 1)
        self.assertIn('has no [vyfocus]', str(said.call_args))


if __name__ == '__main__':
    unittest.main()
