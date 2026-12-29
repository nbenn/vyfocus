"""An identity provider that lets everybody in as kim, without asking.

For the tests, and to try the login: python3 -m test.fake_idp
"""
import base64
import hashlib
import json
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingTCPServer

from joserfc import jwt
from joserfc.jwk import RSAKey

SECRET = 'invented'


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        s, url = self.server, urllib.parse.urlsplit(self.path)
        params = dict(urllib.parse.parse_qsl(url.query))
        if url.path == '/.well-known/openid-configuration':
            self.answer({'issuer': s.url, 'authorization_endpoint': s.url + '/authorize', 'token_endpoint': s.url + '/token',
                         'jwks_uri': s.url + '/keys', 'userinfo_endpoint': s.url + '/userinfo',
                         'id_token_signing_alg_values_supported': ['RS256']})
        elif url.path == '/keys':
            self.answer({'keys': [s.key.as_dict(private=False)]})
        elif url.path == '/userinfo':
            self.answer({'sub': 'u1', **s.userinfo})
        else:
            s.asked = params
            self.send_response(302)
            self.send_header('Location', params['redirect_uri'] + '?' + urllib.parse.urlencode(
                {'code': 'c1', 'state': params['state']}))
            self.end_headers()

    def do_POST(self):
        s = self.server
        body = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers['Content-Length'])).decode()))
        proof = base64.urlsafe_b64encode(hashlib.sha256(body.get('code_verifier', '').encode()).digest()).rstrip(b'=').decode()
        password = base64.b64decode(self.headers.get('Authorization', '').removeprefix('Basic ')).decode()
        if body['code'] != 'c1' or proof != s.asked['code_challenge'] or password != f'vyfocus:{SECRET}':
            return self.answer({'error': 'invalid_grant'}, 400)
        now = int(time.time())
        claims = {'iss': s.url, 'aud': 'vyfocus', 'sub': 'u1', 'iat': now, 'exp': now + 60, 'nonce': s.asked['nonce'], **s.claims}
        self.answer({'access_token': 'a1', 'token_type': 'Bearer', 'expires_in': 300,
                     'id_token': jwt.encode({'alg': 'RS256', 'kid': s.key.kid}, claims, s.signer)})

    def answer(self, data, status=200):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def log_message(self, *_):
        pass


class Provider(ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    def __init__(self, port=0):
        super().__init__(('127.0.0.1', port), Handler)
        self.url = f'http://127.0.0.1:{self.server_address[1]}'
        self.key = self.signer = RSAKey.generate_key(2048, {'kid': 'k1'})
        self.claims, self.userinfo, self.asked = {'name': 'Kim', 'groups': ['admins']}, {}, {}


if __name__ == '__main__':
    print('http://127.0.0.1:9099, client vyfocus, secret ' + SECRET)
    Provider(9099).serve_forever()
