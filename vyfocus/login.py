"""Login through an identity provider with OpenID Connect: Authentik, Keycloak, Authelia, Google and others.

Authlib does the protocol. vyfocus only remembers the name, in a signed cookie, and has no users of its own.
Everything needs the login, except what is in `OPEN` and what has its own token.

Settings (environment): VYFOCUS_OIDC_ISSUER turns it on, and then needs VYFOCUS_OIDC_CLIENT_ID,
VYFOCUS_OIDC_CLIENT_SECRET and VYFOCUS_URL, the address of vyfocus in the browser. Optional: VYFOCUS_OIDC_ALLOW,
VYFOCUS_OIDC_SCOPE
"""
import hashlib
import hmac
import html
import time
from dataclasses import dataclass

import httpx2
from authlib.common.errors import AuthlibBaseError
from authlib.integrations.starlette_client import OAuth
from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

from .config import ConfigError

HOURS = 12
OPEN = ('/healthz', '/login', '/login/callback', '/logout')


@dataclass
class Provider:
    issuer: str
    client_id: str
    client_secret: str
    url: str
    allow: tuple = ()  # groups and mail addresses. Empty: everybody whom the provider lets in
    scope: str = 'openid profile email'


def from_environment(env):
    """None without any of the settings. Half of them is an error: the page would be open without anybody noticing"""
    names = {'issuer': 'VYFOCUS_OIDC_ISSUER', 'client_id': 'VYFOCUS_OIDC_CLIENT_ID',
             'client_secret': 'VYFOCUS_OIDC_CLIENT_SECRET', 'url': 'VYFOCUS_URL'}
    found = {k: env.get(name, '').strip() for k, name in names.items()}
    allow = tuple(x.strip() for x in env.get('VYFOCUS_OIDC_ALLOW', '').split(',') if x.strip())
    if not any(v for k, v in found.items() if k != 'url') and not allow:
        return None
    missing = [names[k] for k, v in found.items() if not v]
    if missing:
        raise ConfigError(f"the login needs {', '.join(missing)} as well")
    scope = env.get('VYFOCUS_OIDC_SCOPE', '').strip()
    return Provider(**found, allow=allow, **({'scope': scope} if scope else {}))


def may_enter(allow, claims):
    if not allow:
        return True
    groups = claims.get('groups') or []
    names = {groups} if isinstance(groups, str) else {g for g in groups if isinstance(g, str)}
    # Some providers let people type in any address, and say so
    if claims.get('email') and claims.get('email_verified') is not False:
        names.add(claims['email'])
    return bool(names & set(allow))


def user(request):
    """Name of who is logged in, or None"""
    session = request.scope.get('session') or {}
    return session.get('user') if session.get('until', 0) > time.time() else None


def refuse(request):
    """Answer for somebody who isn't logged in: the page leads to the login, everything else says 401"""
    if request.method == 'GET' and request.url.path == '/':
        query = request.url.query
        return RedirectResponse('/login' + (f'?{query}' if query else ''), 302)
    return JSONResponse({'detail': 'please log in'}, 401)


def _message(text, status, link='Log in'):
    return HTMLResponse('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
                        '<title>vyfocus</title><body style="font:16px system-ui;margin:20vh auto;max-width:28rem;padding:0 1rem">'
                        f'<p>{html.escape(text)}</p><p><a href="/login">{link}</a></p>', status)


def add(app, provider):
    """The pages for logging in and out. Call it after the other middleware: the cookie has to be read first"""
    base = provider.url.rstrip('/')
    idp = OAuth().register(
        'idp', client_id=provider.client_id, client_secret=provider.client_secret,
        server_metadata_url=provider.issuer.rstrip('/') + '/.well-known/openid-configuration',
        client_kwargs={'scope': provider.scope, 'code_challenge_method': 'S256', 'timeout': 10})

    @app.get('/login')
    async def login(request: Request):
        request.session.clear()
        request.session['query'] = request.url.query[:500]
        try:
            return await idp.authorize_redirect(request, base + '/login/callback')
        except (httpx2.HTTPError, AuthlibBaseError, ValueError, KeyError, RuntimeError):
            return _message('The identity provider does not answer.', 502, 'Try again')

    @app.get('/login/callback')
    async def callback(request: Request):
        query = request.session.get('query', '')
        try:
            token = await idp.authorize_access_token(request)
            claims = dict(token['userinfo'])
            if provider.allow and 'groups' not in claims and 'userinfo_endpoint' in await idp.load_server_metadata():
                more = await idp.userinfo(token=token)  # some providers name the groups only there
                if more.get('sub') == claims['sub']:
                    claims = {**more, **claims}
        except httpx2.HTTPError:
            return _message('The identity provider does not answer.', 502, 'Try again')
        except (AuthlibBaseError, ValueError, KeyError, RuntimeError):
            request.session.clear()
            return _message('The login did not work.', 403, 'Try again')
        request.session.clear()
        name = str(claims.get('name') or claims.get('preferred_username') or claims.get('email') or claims['sub'])[:100]
        if not may_enter(provider.allow, claims):
            return _message(f'{name} may not use vyfocus.', 403, 'Log in as somebody else')
        request.session.update(user=name, until=int(time.time()) + HOURS * 3600)
        return RedirectResponse('/' + (f'?{query}' if query else ''), 302)

    @app.get('/logout')
    def logout(request: Request):
        request.session.clear()
        return _message('You are logged out of vyfocus. You may still be logged in at the identity provider.', 200)

    # Made from the client secret, so there is no other secret to keep, and people stay logged in after a restart
    key = hmac.new(provider.client_secret.encode(), b'vyfocus session', hashlib.sha256).hexdigest()
    app.add_middleware(SessionMiddleware, secret_key=key, session_cookie='vyfocus', max_age=HOURS * 3600,
                       same_site='lax', https_only=base.startswith('https://'))
