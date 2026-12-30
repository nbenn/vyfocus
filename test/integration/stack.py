"""A real Prometheus and Loki in containers, for the integration tests. Needs Docker on Linux.

Both use the network of the computer, so that they reach what listens on 127.0.0.1.
"""
import json
import os
import subprocess
import time
import urllib.parse
import urllib.request

PROMETHEUS, LOKI, NODE = 'prom/prometheus:v3.17.0', 'grafana/loki:3.7.11', 'quay.io/prometheus/node-exporter:v1.13.1'
PROMETHEUS_URL, LOKI_URL = 'http://127.0.0.1:9090', 'http://127.0.0.1:3100'


def docker(*command):
    done = subprocess.run(['docker', *command], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f'docker {command[0]}: {done.stderr.strip()}')
    return done.stdout


def ask(url, **params):
    with urllib.request.urlopen(f'{url}?{urllib.parse.urlencode(params)}', timeout=10) as r:
        return json.load(r)['data']['result']


def answers(url):
    try:
        urllib.request.urlopen(url, timeout=2).close()
        return True
    except OSError:
        return False


def wait(done, what, seconds=120):
    """-> the first answer that isn't empty"""
    end = time.time() + seconds
    while True:
        found = done()
        if found:
            return found
        if time.time() > end:
            raise RuntimeError(f'waited {seconds} s for {what}')
        time.sleep(1)


class Stack:
    """targets: {job: (address, name of the router)}, collected every two seconds"""

    def __init__(self, folder, targets):
        self.folder, self.started = os.path.abspath(folder), []
        config = {'global': {'scrape_interval': '2s'}, 'scrape_configs': [
            {'job_name': job, 'static_configs': [{'targets': [address], 'labels': {'node': name}}]}
            for job, (address, name) in targets.items()]}
        with open(os.path.join(folder, 'prometheus.yml'), 'w', encoding='utf-8') as f:
            json.dump(config, f)  # JSON is YAML

    def run(self, name, image, *more, options=()):
        docker('run', '--detach', '--network', 'host', '--name', f'vyfocus-test-{name}', *options, image, *more)
        self.started.append(name)

    def __enter__(self):
        try:
            self.run('prometheus', PROMETHEUS,
                     options=('--volume', f'{self.folder}/prometheus.yml:/etc/prometheus/prometheus.yml:ro'))
            # Without its cache, which would remember for a while that there was nothing
            self.run('loki', LOKI, '-config.file=/etc/loki/local-config.yaml', '-querier.cache-results=false')
            self.ready()
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        for name in self.started:
            log = subprocess.run(['docker', 'logs', f'vyfocus-test-{name}'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
            with open(os.path.join(self.folder, f'{name}.log'), 'wb') as f:
                f.write(log)
            docker('rm', '--force', '--volumes', f'vyfocus-test-{name}')

    def ready(self):
        wait(lambda: answers(f'{PROMETHEUS_URL}/-/ready') and answers(f'{LOKI_URL}/ready'), 'Prometheus and Loki')

    @staticmethod
    def stop(name):
        docker('stop', f'vyfocus-test-{name}')

    def start(self, name):
        docker('start', f'vyfocus-test-{name}')
        self.ready()

    @staticmethod
    def prometheus(query):
        return ask(f'{PROMETHEUS_URL}/api/v1/query', query=query)

    @staticmethod
    def loki(query='{job="vyos"}', hours=48):
        """[(router, kind, time in nanoseconds, text)] by time"""
        # It looks for events older than 3 hours only on its disk, where a new one usually arrives after half an hour or more
        urllib.request.urlopen(urllib.request.Request(f'{LOKI_URL}/flush', b'', method='POST'), timeout=30).close()
        now = time.time_ns()
        found = ask(f'{LOKI_URL}/loki/api/v1/query_range', query=query, limit=5000, start=now - hours * 3600 * 10**9, end=now + 10**9)
        return sorted(((s['stream']['host'], s['stream']['kind'], int(t), text) for s in found for t, text in s['values']),
                      key=lambda e: e[2])
