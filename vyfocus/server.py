"""The web page: shows the newest config, its history and live numbers from Prometheus.

It never contacts the router. Configs come in by `POST /api/config`, which needs
the token from VYFOCUS_TOKEN. Reading needs no login; put it behind whatever
protects your other internal pages.

Settings (environment): VYFOCUS_DATA, VYFOCUS_TOKEN, VYFOCUS_PROMETHEUS,
VYFOCUS_PROMETHEUS_LABELS
"""
import functools
import hmac
import os
import time

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse

from .compare import compare
from .config import ConfigError, load
from .model import build
from .report import page
from .stats import RANGES, Prometheus, StatsError
from .store import Store

MAX_SIZE = 5_000_000
CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; " \
      "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def create_app(data, token='', prometheus=None):
    app = FastAPI(title='vyfocus', docs_url=None, redoc_url=None, openapi_url=None)
    store = Store(data)

    @functools.lru_cache(maxsize=8)
    def model(version):
        tree = store.load(version)
        return tree and build(tree)

    def tree(version):
        found = store.load(version)
        if found is None:
            raise HTTPException(404, 'no such version')
        return found

    @app.middleware('http')
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers.update({'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff',
                                 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store'})
        return response

    @app.get('/', response_class=HTMLResponse)
    def index():
        return page()

    @app.get('/healthz')
    def healthz():
        return {'ok': True}

    @app.get('/api/versions')
    def versions():
        return {'versions': store.versions(), 'stats': prometheus is not None}

    @app.get('/api/versions/{version}')
    def show(version: str):
        found = model(version)
        if found is None:
            raise HTTPException(404, 'no such version')
        return found

    @app.get('/api/compare')
    def compare_versions(old: str, new: str):
        return compare(tree(old), tree(new))

    @app.get('/api/stats')
    def stats():
        return ask(lambda: prometheus.now())

    @app.get('/api/traffic')
    def traffic(span: str = '1h'):
        if span not in RANGES:
            raise HTTPException(400, 'span is one of ' + ', '.join(RANGES))
        return ask(lambda: prometheus.traffic(span, time.time()))

    def ask(question):
        if prometheus is None:
            raise HTTPException(404, 'no Prometheus configured')
        try:
            return question()
        except StatsError as e:
            raise HTTPException(502, str(e)) from None

    @app.post('/api/config')
    async def add(request: Request):
        given = request.headers.get('authorization', '').removeprefix('Bearer ').encode()
        if not token:
            raise HTTPException(403, 'uploads are off: VYFOCUS_TOKEN is not set')
        if not hmac.compare_digest(given, token.encode()):
            raise HTTPException(401, 'wrong token')
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_SIZE:
                raise HTTPException(413, 'the config is too large')

        def store_it():
            new = load(body.decode('utf-8'))
            build(new)  # refuse what can't be shown
            return store.add(new)
        try:
            version, is_new = await run_in_threadpool(store_it)
        except UnicodeDecodeError:
            raise HTTPException(400, 'not a text file') from None
        except ConfigError as e:
            raise HTTPException(400, str(e)) from None
        return {'id': version, 'new': is_new}

    return app


def run(host, port):
    url = os.environ.get('VYFOCUS_PROMETHEUS')
    app = create_app(os.environ.get('VYFOCUS_DATA', 'data'), os.environ.get('VYFOCUS_TOKEN', ''),
                     Prometheus(url, os.environ.get('VYFOCUS_PROMETHEUS_LABELS', '')) if url else None)
    uvicorn.run(app, host=host, port=port, server_header=False)
