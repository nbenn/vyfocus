"""History of configs: one JSON file each, without secrets"""
import hashlib
import json
import os
import re
import time

from .config import strip


class Store:
    def __init__(self, folder):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)

    def versions(self):
        """Newest first: [{id, time}]"""
        names = sorted((n[:-5] for n in os.listdir(self.folder) if re.fullmatch(r'\d{10}-[0-9a-f]{12}\.json', n)),
                       reverse=True)
        return [{'id': n, 'time': int(n[:10])} for n in names]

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
        path = os.path.join(self.folder, version + '.json')
        with open(path + '.tmp', 'w', encoding='utf-8') as f:
            json.dump(tree, f)
        os.replace(path + '.tmp', path)
        return version, True
