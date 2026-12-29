import http.server
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

from test.fake_router import router
from vyfocus.config import ConfigError, load_file
from vyfocus.exporter import cli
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
        server.got, server.answers = [], {}
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    @staticmethod
    def url(server):
        return f'http://127.0.0.1:{server.server_address[1]}'

    def once(self, now=NOW, commit='x'):
        answer = router(build(HOME), NOW, hours=30)

        def run(*command):
            if 'configuration' in command:
                return json.dumps({'system': {'login': {'user': {'a': {'plaintext-password': 'hunter2'}}}}})
            return f'|{NOW - 7000}|admin|cli|{commit}|\n' if 'commits' in command[-1] else answer(*command)
        return cli.once(self.options, run, now)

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
        self.assertEqual(len(self.once(NOW - 7200)), 3)
        self.assertEqual((self.vyfocus.got, len(self.once(NOW - 3600))), ([], 3))
        self.vyfocus.answers = {}
        self.assertEqual(self.once(), [])
        self.assertEqual(len(self.configs(self.vyfocus)), 1)
        a, b = self.events(self.vyfocus), self.events(self.loki)
        self.assertEqual(len(b), len(set(b)))
        self.assertLessEqual(set(b) - set(a), {e for e in b if int(e[1]) < (NOW - 86400) * 10**9})

    def test_long_outage(self):
        """A bit in every run"""
        cli.State(self.options['state']).set(events={self.options['loki']['url']: NOW - 30 * 3600})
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

    def test_settings(self):
        path = os.path.join(self.folder, 'x.toml')
        self.assertEqual(cli.settings(path)['state'], cli.STATE)
        for text in ('x', 'nam = "a"', 'name = 1', 'vyfocus = "a"', '[loki]', '[loki]\nurl = "ftp://x"', '[vyfocus]\nurl = "http://x"\nuser = "a"'):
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
