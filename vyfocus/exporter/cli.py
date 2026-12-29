"""vyfocus-exporter: sends numbers, events and the config of this router. Runs on VyOS as root, once a minute.

Settings, all optional, in /config/vyfocus/exporter.toml:

    name = "gateway"             # of this router, otherwise its host name
    textfile = "/run/node_exporter/collector"    # numbers for Prometheus, if this folder exists

    [vyfocus]
    url = "https://vyfocus.home.example"
    token = "..."

    [loki]                       # events, also with or without vyfocus
    url = "https://loki.home.example"
    user = "..."                 # or a token, or nothing
    password = "..."
    tenant = "..."               # X-Scope-OrgID
"""
import argparse
import base64
import fcntl
import functools
import json
import os
import resource
import socket
import sys
import syslog
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

from .. import __version__
from ..config import ConfigError, load
from . import journal, metrics, numbers

SETTINGS = '/config/vyfocus/exporter.toml'
STATE = '/var/lib/vyfocus-exporter'
KNOWN = {'name': str, 'textfile': str, 'state': str, 'vyfocus': {'url': str, 'token': str},
         'loki': {'url': str, 'token': str, 'user': str, 'password': str, 'tenant': str}}
LATE = 5            # seconds until everything is in the journal
FIRST = 86400       # how far to look back the first time
LONGEST = 7 * 86400
SPAN = 3600         # of the journal in one go
SPANS = 24          # in one run, the rest follows in the next one
BATCH = 5000        # events in one request
REFUSED = (400, 413, 422)  # sending the same again would not help
COMMITS = '/config/archive/commits'


class SendError(Exception):
    def __init__(self, text, status=0):
        super().__init__(text)
        self.status = status


def settings(path):
    try:
        with open(path, 'rb') as f:
            found = tomllib.load(f)
    except FileNotFoundError:
        found = {}
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f'{path}: {e}') from None
    _known(found, KNOWN, path)
    for part in ('vyfocus', 'loki'):
        if part in found and not found[part].get('url', '').startswith(('https://', 'http://')):
            raise ConfigError(f'{path}: [{part}] needs a url')
    return {'name': socket.gethostname().partition('.')[0], 'textfile': '/run/node_exporter/collector', 'state': STATE, **found}


def _known(found, known, path):
    for key, value in found.items():
        if key not in known:
            raise ConfigError(f'{path}: unknown setting {key}')
        if isinstance(known[key], dict) and isinstance(value, dict):
            _known(value, known[key], path)
        elif isinstance(known[key], dict) or not isinstance(value, known[key]):
            raise ConfigError(f'{path}: {key} has the wrong type')


def send(target, method, path, data, kind):
    headers = {'Content-Type': kind, 'User-Agent': f'vyfocus-exporter/{__version__}'}
    if 'token' in target:
        headers['Authorization'] = f"Bearer {target['token']}"
    elif 'user' in target:
        login = f"{target['user']}:{target.get('password', '')}".encode()
        headers['Authorization'] = f'Basic {base64.b64encode(login).decode()}'
    if 'tenant' in target:
        headers['X-Scope-OrgID'] = target['tenant']
    url = target['url'].rstrip('/') + path
    try:
        urllib.request.urlopen(urllib.request.Request(url, data.encode(), headers, method=method), timeout=20).close()
    except urllib.error.HTTPError as e:
        with e:
            text = e.read(200).decode(errors='replace').strip()
        raise SendError(f'{url}: {e.code} {text}', e.code) from None
    except (OSError, ValueError) as e:  # URLError is an OSError
        raise SendError(f'{url}: {e}') from None


def streams(entries, name):
    """The body for the push API of Loki"""
    out = {}
    for moment, labels, text in entries:
        out.setdefault(tuple(labels.items()), []).append([f'{moment}000', text])
    return json.dumps({'streams': [{'stream': {'job': 'vyos', 'host': name, **dict(labels)}, 'values': values}
                                   for labels, values in out.items()]})


def write_file(path, text):
    """All at once: somebody may read it at any time"""
    with tempfile.NamedTemporaryFile('w', dir=os.path.dirname(path), prefix='.', delete=False, encoding='utf-8') as f:
        f.write(text)
    os.chmod(f.name, 0o644)
    os.replace(f.name, path)


class State:
    """What has been delivered: {config: mark, events: {url: time}}"""

    def __init__(self, folder):
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self.path = os.path.join(folder, 'state.json')
        try:
            with open(self.path, encoding='utf-8') as f:
                self.data = json.load(f)
        except (FileNotFoundError, ValueError):
            self.data = {}

    def set(self, **more):
        self.data |= more
        write_file(self.path, json.dumps(self.data))


def config(run):
    """The config without its secrets, None if it can't be read"""
    text = run('/opt/vyatta/bin/vyatta-op-cmd-wrapper', 'show', 'configuration', 'json')
    return text and json.dumps(load(text))


def send_config(target, name, run):
    text = config(run)
    if not text:
        raise SendError('the config cannot be read')
    send(target, 'POST', f'/api/config/{urllib.parse.quote(name)}', text, 'application/json')


def once(options, run=numbers.run, now=None):
    """-> what went wrong"""
    now, name, state, problems = int(now or time.time()), options['name'], State(options['state']), []
    vyfocus, loki = options.get('vyfocus'), options.get('loki')

    def attempt(action, *args):
        try:
            action(*args)
            return True
        except (SendError, ConfigError, OSError) as e:
            problems.append(e)
            return False
    if vyfocus:
        # The newest line of the commit log. Without one, the config goes out every hour
        mark = next(iter((run('cat', COMMITS) or '').splitlines()), '') or f'hour {now // 3600}'
        if state.data.get('config') != mark and attempt(send_config, vyfocus, name, run):
            state.set(config=mark)
    used, start = _cpu(), time.monotonic()
    found, failed = numbers.collect(run)
    own = {'seconds': round(time.monotonic() - start, 3), 'cpu': round(_cpu() - used, 3)}
    if os.path.isdir(options['textfile']):
        attempt(write_file, os.path.join(options['textfile'], 'vyos.prom'), metrics.write(found, failed, own, personal=False))
    if vyfocus:
        path = f'/metrics/job/vyos/instance/{urllib.parse.quote(name)}'
        if not attempt(send, vyfocus, 'PUT', path, metrics.write(found, failed, own), 'text/plain; version=0.0.4'):
            if getattr(problems[-1], 'status', 0) == 404:  # vyfocus doesn't know this router (any more)
                state.set(config='')
    spans = functools.cache(lambda since, until: journal.collect(run, since, until))
    for target in filter(None, (vyfocus, loki)):
        attempt(_events, target, name, state, spans, now - LATE)
    return problems


def _events(target, name, state, spans, end):
    sent = state.data.get('events', {})
    since = max(end - LONGEST, min(end, sent.get(target['url'], end - FIRST)))
    refused = None
    for _ in range(SPANS):
        if since >= end:
            break
        until = min(end, since + SPAN)
        entries = spans(since, until)
        for i in range(0, len(entries), BATCH):
            try:
                send(target, 'POST', '/loki/api/v1/push', streams(entries[i:i + BATCH], name), 'application/json')
            except SendError as e:
                if e.status not in REFUSED:
                    raise
                refused = e
        since = until
        sent[target['url']] = since
        state.set(events=sent)
    if refused:
        raise refused


def _cpu():
    return sum(resource.getrusage(who).ru_utime + resource.getrusage(who).ru_stime
               for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN))


def _tell(problem):
    if sys.stderr.isatty():
        print(f'vyfocus-exporter: {problem}', file=sys.stderr)
    else:
        syslog.openlog('vyfocus-exporter')
        syslog.syslog(syslog.LOG_ERR, str(problem)[:500])


def main(argv=None):
    parser = argparse.ArgumentParser(prog='vyfocus-exporter', description='Sends numbers, events and the config of this router',
                                     epilog='The settings are explained in the README of vyfocus.')
    parser.add_argument('--version', action='version', version=__version__)
    parser.add_argument('--settings', default=SETTINGS, help=f'default: {SETTINGS}')
    parser.add_argument('what', nargs='?', default='all', choices=('all', 'config', 'show'),
                        help='all: send everything that is new, for the task scheduler (default). config: only the config, '
                             'for the commit hook. show: print the numbers and the events of the last hour, send nothing')
    args = parser.parse_args(argv)
    try:
        options = settings(args.settings)
        if args.what == 'show':
            now = int(time.time())
            print(metrics.write(*numbers.collect()), end='')
            for moment, labels, text in journal.collect(numbers.run, now - 3600, now):
                print(f"# {time.strftime('%H:%M:%S', time.localtime(moment / 1e6))} {labels['kind']}: {text}")
            return 0
        if args.what == 'config':
            if 'vyfocus' not in options:
                raise ConfigError(f'{args.settings} has no [vyfocus]')
            send_config(options['vyfocus'], options['name'], numbers.run)
            return 0
        os.makedirs(options['state'], mode=0o700, exist_ok=True)
        with open(os.path.join(options['state'], 'lock'), 'w') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return 0  # the last run is still busy
            problems = once(options)
    except (ConfigError, SendError, OSError) as e:
        problems = [e]
    for problem in problems:
        _tell(problem)
    return int(bool(problems))
