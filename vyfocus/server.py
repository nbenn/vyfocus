"""The web page: for each router the newest config, its history, what the router is doing, and graphs from Prometheus.

It never contacts a router. Configs come in by `POST /api/config/<router>`. What the router is doing comes in like to
a Pushgateway, `PUT /metrics/job/vyos/instance/<router>`, and events like to Loki, `POST /loki/api/v1/push`.
All need the token from VYFOCUS_TOKEN. Reading needs a login if there is an identity provider, see login.py; otherwise put it behind whatever protects your other internal pages.

LLMs can ask at /mcp, with the token from VYFOCUS_MCP_TOKEN.

Settings (environment): VYFOCUS_DATA, VYFOCUS_TOKEN, VYFOCUS_MCP_TOKEN,
VYFOCUS_PROMETHEUS, VYFOCUS_PROMETHEUS_LABELS, and those of login.py
"""
import base64
import binascii
import functools
import hmac
import os
import time

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, Response

from . import assistant, live, login, receive
from .compare import compare
from .config import ConfigError, load
from .exporter.metrics import INTERVAL
from .model import build
from .report import page
from .stats import RANGES, Prometheus, StatsError
from .store import Routers

MAX_SIZE = 5_000_000
LOKI = '/loki/api/v1/push'
UPLOADS = ('/api/config/', '/metrics/job/', LOKI)
CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; " \
      "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def allowed(request, token):
    """As a bearer token, or as the password of any user, for programs that only know that"""
    kind, _, given = request.headers.get('authorization', '').partition(' ')
    if kind.lower() == 'basic':
        try:
            given = base64.b64decode(given).decode().partition(':')[2]
        except (binascii.Error, UnicodeDecodeError):
            return False
    return bool(token) and hmac.compare_digest(given.encode(), token.encode())


def create_app(data, token='', prometheus=None, mcp_token='', provider=None):
    routers, recent = Routers(data), live.Live()
    mcp = assistant.web(assistant.Stored(routers)) if mcp_token else None
    app = FastAPI(title='vyfocus', docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=mcp and (lambda _: mcp.router.lifespan_context(mcp)))

    @functools.lru_cache(maxsize=32)
    def model(router, version):
        return build(tree(router, version))

    def store(router):
        found = routers.get(router)
        if found is None:
            raise HTTPException(404, 'no such router')
        return found

    def tree(router, version):
        found = store(router).load(version)
        if found is None:
            raise HTTPException(404, 'no such version')
        return found

    @app.middleware('http')
    async def headers(request, call_next):
        if mcp and request.url.path == '/mcp' and not allowed(request, mcp_token):
            return JSONResponse({'detail': 'wrong token'}, 401, {'WWW-Authenticate': 'Bearer'})
        own_token = mcp and request.url.path == '/mcp' or \
            request.method in ('POST', 'PUT') and request.url.path.startswith(UPLOADS)
        if provider and not own_token and request.url.path not in login.OPEN and not login.user(request):
            response = login.refuse(request)
        else:
            response = await call_next(request)
        response.headers.update({'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff',
                                 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store'})
        return response

    if provider:
        login.add(app, provider)

    @app.get('/', response_class=HTMLResponse)
    def index():
        return page()

    @app.get('/healthz')
    def healthz():
        return {'ok': True}

    @app.get('/api/routers')
    def show_routers(request: Request):
        return {'routers': [{'name': n, 'versions': routers.get(n).versions()} for n in routers.names()],
                'stats': prometheus is not None, 'user': login.user(request)}

    @app.get('/api/routers/{router}/versions/{version}')
    def show(router: str, version: str):
        return model(router, version)

    @app.get('/api/compare')
    def compare_versions(old: str, new: str):
        """old, new: <router>/<version>, the routers may differ"""
        return compare(*(tree(*x.partition('/')[::2]) for x in (old, new)))

    @app.get('/api/routers/{router}/stats')
    def stats(router: str):
        return ask(router, lambda p: p.now())

    @app.get('/api/routers/{router}/traffic')
    def traffic(router: str, span: str = '1h'):
        if span not in RANGES:
            raise HTTPException(400, 'span is one of ' + ', '.join(RANGES))
        return ask(router, lambda p: p.traffic(span, time.time()))

    def ask(router, question):
        if prometheus is None:
            raise HTTPException(404, 'no Prometheus configured')
        store(router)
        try:
            return question(prometheus.router(router, only=len(routers.names()) == 1))
        except StatsError as e:
            raise HTTPException(502, str(e)) from None

    @app.get('/api/routers/{router}/status')
    def status(router: str):
        """The last one the router has sent, or null"""
        return store(router).status()

    @app.get('/api/routers/{router}/live')
    def show_live(router: str):
        """Traffic, processor and rules of the last minutes, or null. While somebody asks, the exporter sends more often"""
        store(router)
        return recent.show(router)

    @app.get('/api/routers/{router}/events')
    def show_events(router: str, days: int = 1):
        """What has happened in the last days, or null"""
        if days not in (1, 7):
            raise HTTPException(400, 'days is 1 or 7')
        return store(router).events(days)

    @app.get('/api/routers/{router}/services')
    def show_services(router: str):
        """Every service in the config, and whether it works"""
        return store(router).services()

    @app.get('/api/routers/{router}/devices')
    def show_devices(router: str):
        return store(router).devices()

    @app.get('/api/routers/{router}/devices/{address}')
    def show_device(router: str, address: str):
        try:
            return store(router).device(address)
        except ConfigError as e:
            raise HTTPException(404, str(e)) from None

    async def upload(request):
        if not token:
            raise HTTPException(403, 'uploads are off: VYFOCUS_TOKEN is not set')
        if not allowed(request, token):
            raise HTTPException(401, 'wrong token')
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_SIZE:
                raise HTTPException(413, 'this is too large')
        try:
            return body.decode('utf-8')
        except UnicodeDecodeError:
            raise HTTPException(400, 'not a text file') from None

    @app.put('/metrics/job/{job}/instance/{router}')
    @app.post('/metrics/job/{job}/instance/{router}')
    async def set_numbers(job: str, router: str, request: Request):
        """Like a Pushgateway"""
        text = await upload(request)

        def store_it():
            found = receive.numbers(text)
            known, often = store(router), recent.add(router, found)
            if recent.due(router):
                known.set_status(found)
            return often
        often = await handle(store_it)
        return Response(status_code=202, headers={INTERVAL: str(often)} if often else None)

    @app.post(LOKI)
    async def add_events(request: Request):
        """Like Loki. The label `host` is the name of the router"""
        text = await upload(request)

        def store_it():
            found = receive.events(text)
            for router, entries in [(store(router), entries) for router, entries in found.items()]:
                router.add_events(entries)
        await handle(store_it)
        return Response(status_code=204)

    async def handle(action):
        try:
            return await run_in_threadpool(action)
        except ConfigError as e:
            raise HTTPException(400, str(e)) from None

    @app.post('/api/config/{router}')
    async def add(router: str, request: Request):
        text = await upload(request)

        def store_it():
            new = load(text)
            build(new)  # refuse what can't be shown
            return routers.add(router, new)
        version, is_new = await handle(store_it)
        return {'id': version, 'new': is_new}

    if mcp:
        app.mount('/', mcp)  # last: it takes every path that is left

    return app


def run(host, port):
    url = os.environ.get('VYFOCUS_PROMETHEUS')
    app = create_app(os.environ.get('VYFOCUS_DATA', 'data'), os.environ.get('VYFOCUS_TOKEN', ''),
                     Prometheus(url, os.environ.get('VYFOCUS_PROMETHEUS_LABELS', '')) if url else None,
                     os.environ.get('VYFOCUS_MCP_TOKEN', ''), login.from_environment(os.environ))
    uvicorn.run(app, host=host, port=port, server_header=False)
