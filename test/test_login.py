import os
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

try:
    import httpx2
    from fastapi.testclient import TestClient
    from joserfc.jwk import RSAKey

    from test.fake_idp import SECRET, Provider as Fake
    from vyfocus.login import Provider, from_environment, may_enter
    from vyfocus.server import create_app
except ImportError:
    TestClient = None

from vyfocus.config import ConfigError

EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'examples', 'home.set')
TOKEN = {'Authorization': 'Bearer secret'}


@unittest.skipUnless(TestClient, 'needs the web packages')
class Login(unittest.TestCase):
    def setUp(self):
        self.idp = Fake()
        threading.Thread(target=self.idp.serve_forever, daemon=True).start()
        self.addCleanup(self.idp.server_close)
        self.addCleanup(self.idp.shutdown)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def client(self, issuer='', url='http://testserver', mcp='', **more):
        provider = Provider(issuer or self.idp.url, 'vyfocus', SECRET, url, **more)
        return TestClient(create_app(self.folder, 'secret', mcp_token=mcp, provider=provider), follow_redirects=False)

    def log_in(self, client, start='/login', **change):
        """Follows the browser to the provider and back"""
        there = client.get(start).headers['location']
        back = urllib.parse.urlsplit(httpx2.get(there).headers['location'])
        params = dict(urllib.parse.parse_qsl(back.query)) | change
        return client.get(back.path, params=params)

    def test_in_and_out(self):
        client = self.client()
        answer = client.get('/?router=gateway')
        self.assertEqual((answer.status_code, answer.headers['location']), (302, '/login?router=gateway'))
        self.assertIn('frame-ancestors', answer.headers['content-security-policy'])
        answer = self.log_in(client, '/login?router=gateway')
        self.assertEqual((answer.status_code, answer.headers['location']), (302, '/?router=gateway'))
        self.assertIn('httponly', answer.headers['set-cookie'].lower())
        self.assertEqual(client.get('/api/routers').json()['user'], 'Kim')
        self.assertEqual(client.get('/').status_code, 200)
        self.assertIn('logged out', client.get('/logout').text)
        self.assertEqual(client.get('/api/routers').status_code, 401)

    def test_everything_needs_it(self):
        client = self.client(mcp='other')
        paths = [r.path for r in client.app.routes if 'GET' in (getattr(r, 'methods', None) or ())]
        self.assertGreater(len(paths), 10)
        for path in [*paths, '/mcp/', '/x', '/API/routers', '/login/x']:
            if path not in ('/', '/healthz', '/login', '/login/callback', '/logout'):
                self.assertEqual(client.get(path).status_code, 401, path)
        self.assertEqual(client.get('/healthz').status_code, 200)
        self.assertEqual(client.post('/api/routers').status_code, 401)
        self.assertEqual(client.get('/mcp').status_code, 401)

    def test_uploads_only_need_their_token(self):
        client = self.client()
        with open(EXAMPLE, 'rb') as f:
            config = f.read()
        self.assertEqual(client.post('/api/config/gateway', content=config).status_code, 401)
        self.assertEqual(client.post('/api/config/gateway', content=config, headers=TOKEN).status_code, 200)
        self.assertEqual(client.put('/metrics/job/vyos/instance/gateway', content='', headers=TOKEN).status_code, 202)
        self.assertEqual(client.post('/loki/api/v1/push', content='{"streams": []}', headers=TOKEN).status_code, 204)
        self.assertEqual(client.get('/api/routers/gateway/status', headers=TOKEN).status_code, 401)  # it does not read

    def test_only_some(self):
        client = self.client(allow=('admins',))
        self.assertEqual(self.log_in(client).status_code, 302)
        self.idp.claims = {'name': '<Lee>', 'groups': ['guests']}
        answer = self.log_in(client)
        self.assertEqual((answer.status_code, '&lt;Lee&gt; may not use' in answer.text), (403, True))
        self.assertEqual(client.get('/api/routers').status_code, 401)
        self.idp.claims, self.idp.userinfo = {}, {'groups': ['admins']}  # named only when asked
        self.assertEqual(self.log_in(client).status_code, 302)
        self.idp.userinfo = {'sub': 'u2', 'groups': ['admins']}  # about somebody else
        self.assertEqual(self.log_in(client).status_code, 403)

    def test_names(self):
        self.assertTrue(may_enter((), {}))
        self.assertTrue(may_enter(('kim@home.example',), {'email': 'kim@home.example'}))
        self.assertFalse(may_enter(('kim@home.example',), {'email': 'kim@home.example', 'email_verified': False}))
        self.assertFalse(may_enter(('admins',), {'groups': 'admins2'}))
        self.assertFalse(may_enter(('admins',), {}))

    def test_forged(self):
        client = self.client()
        self.assertEqual(self.log_in(client, state='other').status_code, 403)
        self.assertEqual(client.get('/login/callback?code=c1&state=x').status_code, 403)
        self.assertEqual(client.get('/login/callback?error=access_denied').status_code, 403)
        for claims in ({'nonce': 'x'}, {'aud': 'another'}, {'iss': 'https://idp.example'}, {'exp': 1}):
            self.idp.claims = claims
            self.assertEqual(self.log_in(client).status_code, 403, claims)
        self.idp.claims, self.idp.signer = {}, RSAKey.generate_key(2048, {'kid': 'k1'})
        self.assertEqual(self.log_in(client).status_code, 403)
        client.cookies.set('vyfocus', 'eyJ1c2VyIjogIktpbSIsICJ1bnRpbCI6IDk5OTk5OTk5OTl9.x.y')
        self.assertEqual(client.get('/api/routers').status_code, 401)

    def test_it_ends(self):
        client = self.client()
        self.log_in(client)
        with mock.patch('vyfocus.login.time.time', return_value=4e9):
            self.assertEqual(client.get('/api/routers').status_code, 401)

    def test_no_answer(self):
        answer = self.client(issuer='http://127.0.0.1:9').get('/login')
        self.assertEqual((answer.status_code, 'does not answer' in answer.text), (502, True))

    def test_secure_cookie(self):
        answer = self.client(url='https://vyfocus.example/').get('/login')
        self.assertIn('secure', answer.headers['set-cookie'].lower())
        self.assertIn(urllib.parse.quote('https://vyfocus.example/login/callback', safe=''), answer.headers['location'])

    def test_settings(self):
        self.assertIsNone(from_environment({}))
        self.assertIsNone(from_environment({'VYFOCUS_URL': 'https://vyfocus.example'}))
        whole = {'VYFOCUS_OIDC_ISSUER': 'https://idp.example', 'VYFOCUS_OIDC_CLIENT_ID': 'a', 'VYFOCUS_OIDC_CLIENT_SECRET': 'b',
                 'VYFOCUS_URL': 'https://vyfocus.example'}
        self.assertEqual(from_environment({**whole, 'VYFOCUS_OIDC_ALLOW': 'admins, kim@home.example'}).allow,
                         ('admins', 'kim@home.example'))
        for name in whole:
            with self.assertRaisesRegex(ConfigError, name):
                from_environment({**whole, name: ''})


if __name__ == '__main__':
    unittest.main()
