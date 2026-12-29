"""History of configs: a folder per router, one JSON file per config, without secrets"""
import hashlib
import json
import os
import re
import tempfile
import time

from . import device, events, services
from .config import ConfigError, strip
from .status import EVENTS


class Routers:
    """A router exists once it has sent a config"""

    def __init__(self, folder):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)

    def names(self):
        return sorted(n for n in os.listdir(self.folder) if valid(n) and self._store(n).versions())

    def get(self, name):
        """Store of a router, None if there is no such router"""
        return self._store(name) if name in self.names() else None

    def add(self, name, tree):
        if not valid(name):
            raise ConfigError('the name of a router has letters, digits, dots, - and _, at most 63')
        os.makedirs(os.path.join(self.folder, name), exist_ok=True)
        return self._store(name).add(tree)

    def _store(self, name):
        return Store(os.path.join(self.folder, name))


def valid(name):
    # The name becomes a folder and part of a Prometheus query
    return re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}', name) is not None


class Store:
    def __init__(self, folder):
        self.folder = folder

    def versions(self):
        """Newest first: [{id, time}]"""
        if not os.path.isdir(self.folder):
            return []
        names = sorted((n[:-5] for n in os.listdir(self.folder) if re.fullmatch(r'\d{10}-[0-9a-f]{12}\.json', n)),
                       reverse=True)
        return [{'id': n, 'time': int(n[:10])} for n in names]

    def set_status(self, status):
        """Only the newest one is kept, but events for some days"""
        now = time.time()
        noticed = services.changes(self._newest(), self.status(), status, now)
        if noticed or any(part in status for part in EVENTS):
            self._write('events.json',
                        events.merge(self._read('events.json'), status, status.get('leases', []), now, noticed))
        self._write('status.json', {'time': int(now), **{k: v for k, v in status.items() if k not in EVENTS}})

    def status(self):
        return self._read('status.json')

    def events(self, days=1):
        """See events.summary; None if the router has never sent any"""
        log = self._read('events.json')
        return log and events.summary(log, self._newest(), (self.status() or {}).get('leases', []), days, time.time())

    def services(self):
        return services.health(self._newest(), self.status())

    def devices(self):
        return device.devices(self._newest(), self.status())

    def device(self, address):
        return device.device(self._newest(), address, self.status(), self._read('events.json'))

    def _newest(self):
        return self.load(self.versions()[0]['id'])

    def _read(self, name):
        try:
            with open(os.path.join(self.folder, name), encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    def _write(self, name, data):
        path = os.path.join(self.folder, name)
        with tempfile.NamedTemporaryFile('w', dir=self.folder, suffix='.tmp', delete=False, encoding='utf-8') as f:
            json.dump(data, f)
        os.replace(f.name, path)

    def load(self, version):
        """Config tree, None if there is no such version"""
        if version not in {v['id'] for v in self.versions()}:
            return None
        with open(os.path.join(self.folder, version + '.json'), encoding='utf-8') as f:
            return json.load(f)

    def add(self, tree):
        """Stores a config unless it is the same as the newest one -> (id, is it new)"""
        tree = strip(tree)
        text = json.dumps(tree, sort_keys=True)
        digest = hashlib.sha256(text.encode()).hexdigest()[:12]
        newest = next(iter(self.versions()), None)
        if newest and newest['id'].endswith(digest):
            return newest['id'], False
        now = max(int(time.time()), newest['time'] + 1 if newest else 0)
        version = f'{now}-{digest}'
        self._write(version + '.json', tree)
        return version, True
