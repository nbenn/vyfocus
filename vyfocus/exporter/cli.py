"""vyfocus-exporter: sends numbers, events and the config of this router. Runs on VyOS as root.

The task scheduler starts it every minute. It stays, and ends when it has a new version or new settings, or when the
scheduler doesn't call any more. So it needs no service of its own, which VyOS would lose with an update.

Settings, all optional, in /config/vyfocus/exporter.toml:

    name = "gateway"             # of this router, otherwise its host name
    interval = 10                # seconds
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
from . import alone, journal, metrics, numbers

SETTINGS = '/config/vyfocus/exporter.toml'
STATE = '/var/lib/vyfocus-exporter'
KNOWN = {'name': str, 'interval': int, 'textfile': str, 'state': str, 'vyfocus': {'url': str, 'token': str},
         'loki': {'url': str, 'token': str, 'user': str, 'password': str, 'tenant': str}}
SLOW = 300          # seconds until everything is read again, not only the quick parts
SOON = 60           # the same after an event that may have changed something
CHANGES = ('connection', 'health', 'config')  # such events
PAUSE = 60          # after something went wrong, before it is tried again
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
    if not 1 <= found.get('interval', 10) <= 60:
        raise ConfigError(f'{path}: interval is in seconds, from 1 to 60')
    return {'interval': 10, 'name': socket.gethostname().partition('.')[0], 'textfile': '/run/node_exporter/collector', 'state': STATE, **found}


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
        with urllib.request.urlopen(urllib.request.Request(url, data.encode(), headers, method=method), timeout=10) as answer:
            return answer.headers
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
    """What has been delivered: {config: mark, events: {url: time}}. The file is up to a minute old, to go easy on the
    disk: events that are sent a second time do no harm"""

    def __init__(self, folder):
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self.path = os.path.join(folder, 'state.json')
        try:
            with open(self.path, encoding='utf-8') as f:
                self.data = json.load(f)
        except (FileNotFoundError, ValueError):
            self.data = {}
        self.saved = time.monotonic()

    def set(self, **more):
        self.data |= more
        if time.monotonic() - self.saved > 60:
            self.save()

    def save(self):
        write_file(self.path, json.dumps(self.data))
        self.saved = time.monotonic()


def config(run):
    """The config without its secrets, None if it can't be read"""
    text = run('/opt/vyatta/bin/vyatta-op-cmd-wrapper', 'show', 'configuration', 'json')
    return text and json.dumps(load(text))


def send_config(target, name, run):
    text = config(run)
    if not text:
        raise ConfigError('the config cannot be read')
    send(target, 'POST', f'/api/config/{urllib.parse.quote(name)}', text, 'application/json')


class Exporter:
    def __init__(self, options, run=numbers.run):
        self.options, self.run, self.state = options, run, State(options['state'])
        self.targets = [options[t] for t in ('vyfocus', 'loki') if t in options]
        self.found = None       # the last numbers
        self.full = 0           # when all of them were read
        self.changed = False    # an event since then
        self.often = None       # seconds between two rounds, while somebody looks at vyfocus
        self.paused = {}        # {address or action: until when}
        self.problems = []
        self.start = 0          # of this round

    def round(self, now=None):
        """-> what went wrong"""
        now, self.problems, self.start = int(now or time.time()), [], time.monotonic()
        name, vyfocus = self.options['name'], self.options.get('vyfocus')
        if vyfocus:
            # The newest line of the commit log. Without one, the config goes out every hour
            mark = next(iter((self.run('cat', COMMITS) or '').splitlines()), '') or f'hour {now // 3600}'
            if self.state.data.get('config') != mark and self._attempt(vyfocus, send_config, vyfocus, name, self.run):
                self.state.set(config=mark)
        start = time.monotonic()
        age = start - self.full
        if self.found is None or age >= SLOW or (self.changed and age >= SOON):
            self.found, self.full, self.changed = numbers.collect(self.run), start, False
        else:
            self.found = numbers.collect(self.run, self.found)
        own = {'seconds': round(time.monotonic() - start, 3), 'cpu': round(_cpu(), 2)}
        if os.path.isdir(self.options['textfile']):
            self._attempt(None, write_file, os.path.join(self.options['textfile'], 'vyos.prom'),
                          metrics.write(*self.found, own, personal=False))
        self.often = None
        if vyfocus:
            self._attempt(vyfocus, self._send_numbers, vyfocus, metrics.write(*self.found, own))
        spans = functools.cache(lambda since, until: journal.collect(self.run, since, until))
        for target in self.targets:
            self._attempt(target, self._send_events, target, spans, now - LATE)
        return self.problems

    def live(self):
        """A round with only the numbers that change all the time, for vyfocus -> what went wrong"""
        self.problems, self.start = [], time.monotonic()
        self.found = numbers.collect(self.run, self.found, numbers.LIVE)
        self.often = None
        self._attempt(self.options['vyfocus'], self._send_numbers, self.options['vyfocus'], metrics.write(*self.found))
        return self.problems

    def _attempt(self, target, action, *args):
        """Not if the target, or this action, has failed a moment ago. A pause ends between two rounds, never within one:
        otherwise the numbers could arrive before the config that they belong to"""
        url, what = target and target['url'], action.__name__
        if any(self.paused.get(x, 0) > self.start for x in (url, what)):
            return False
        try:
            action(*args)
            return True
        except SendError as e:
            self.problems.append(e)
            if e.status not in (404, *REFUSED):  # it did answer, the rest may work
                self.paused[url] = time.monotonic() + PAUSE
        except (ConfigError, OSError) as e:
            self.problems.append(e)
            self.paused[what] = time.monotonic() + PAUSE
        return False

    def _send_numbers(self, target, text):
        path = f"/metrics/job/vyos/instance/{urllib.parse.quote(self.options['name'])}"
        try:
            wanted = send(target, 'PUT', path, text, 'text/plain; version=0.0.4').get(metrics.INTERVAL, '')
            self.often = max(1, int(wanted)) if wanted.isdecimal() else None
        except SendError as e:
            if e.status == 404:  # vyfocus doesn't know this router (any more)
                self.state.set(config='')
            raise

    def _send_events(self, target, spans, end):
        sent = self.state.data.setdefault('events', {})
        since = max(end - LONGEST, min(end, sent.get(target['url'], end - FIRST)))
        refused = None
        for _ in range(SPANS):
            if since >= end:
                break
            until = min(end, since + SPAN)
            entries = spans(since, until)
            self.changed = self.changed or any(labels['kind'] in CHANGES for _, labels, _ in entries)
            for i in range(0, len(entries), BATCH):
                try:
                    send(target, 'POST', '/loki/api/v1/push', streams(entries[i:i + BATCH], self.options['name']), 'application/json')
                except SendError as e:
                    if e.status not in REFUSED:
                        raise
                    refused = e
            since = until
            sent[target['url']] = since
            self.state.set(events=sent)
        if refused:
            raise refused


def once(options, run=numbers.run, now=None):
    """One round -> what went wrong"""
    exporter = Exporter(options, run)
    problems = exporter.round(now)
    exporter.state.save()
    return problems


def stay(options, files, still_wanted=alone.wanted):
    """One round after the other, until one of the files changes or nobody wants it any more"""
    def marks():
        return [(s.st_mtime_ns, s.st_size, s.st_ino) if s else None for s in map(_stat, files)]
    exporter, before = Exporter(options), marks()
    try:
        while marks() == before and still_wanted():
            end = time.monotonic() + options['interval']
            for problem in exporter.round():
                _tell(problem)
            while exporter.often and time.monotonic() + exporter.often < end:
                time.sleep(exporter.often)
                for problem in exporter.live():
                    _tell(problem)
            time.sleep(max(1, min(end - time.monotonic(), exporter.often or 60)))
    finally:
        exporter.state.save()


def _stat(path):
    try:
        return os.stat(path)
    except OSError:
        return None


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
                        help='all: send everything that is new and stay, for the task scheduler (default). config: only the config, '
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
        running = alone.lock()
        if running:
            with running:
                stay(options, [os.path.realpath(sys.argv[0]), args.settings])
        return 0
    except (ConfigError, SendError, OSError) as e:
        _tell(e)
        return 1
