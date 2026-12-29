"""Live numbers about the router, asked from a Prometheus that already collects them.

VyOS brings the exporters: `service monitoring prometheus node-exporter` and
`frr-exporter`. The queries are fixed, so a browser can't use this program to
ask Prometheus for anything else.
"""
import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

RANGES = {'1h': (3600, 60), '6h': (6 * 3600, 300), '24h': (86400, 900), '7d': (7 * 86400, 7200)}  # seconds, step

# {} becomes the labels that select the router. One value each
SINGLE = {
    'uptime': 'time() - node_boot_time_seconds{}',
    'cpu': '100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[5m])))',
    'cores': 'count(node_cpu_seconds_total{mode="idle"})',
    'load': 'node_load5{}',
    'memory_used': 'node_memory_MemTotal_bytes{} - node_memory_MemAvailable_bytes{}',
    'memory_total': 'node_memory_MemTotal_bytes{}',
    'connections': 'node_nf_conntrack_entries{}',
    'connections_max': 'node_nf_conntrack_entries_limit{}',
}
# One value per interface or BGP neighbour
PER_LABEL = {
    'rx': ('device', 'rate(node_network_receive_bytes_total{}[5m]) * 8'),
    'tx': ('device', 'rate(node_network_transmit_bytes_total{}[5m]) * 8'),
    'link': ('device', 'node_network_carrier{}'),
    'errors': ('device', 'increase(node_network_receive_errs_total{}[1h]) + '
                         'increase(node_network_transmit_errs_total{}[1h])'),
    'bgp_up': ('peer', 'max by (peer) (frr_bgp_peer_state{})'),
    'bgp_prefixes': ('peer', 'sum by (peer) (frr_bgp_peer_prefixes_received_count_total{})'),
    'bgp_uptime': ('peer', 'max by (peer) (frr_bgp_peer_uptime_seconds{})'),
}


class StatsError(Exception):
    pass


class Prometheus:
    def __init__(self, url, labels='', timeout=5):
        """labels: what selects the router, e.g. 'node="{router}"'"""
        self.url, self.labels, self.timeout = url.rstrip('/'), labels.strip().strip('{}'), timeout

    def router(self, name, only):
        """The same for one router; only: there are no others"""
        if '{router}' not in self.labels and not only:
            raise StatsError('VYFOCUS_PROMETHEUS_LABELS needs {router} to tell the routers apart')
        return Prometheus(self.url, self.labels.replace('{router}', name), self.timeout)

    def _query(self, query):
        """Adds the labels to every metric"""
        return query.replace('{mode="idle"}', '{mode="idle",}').replace('{}', '{%s}' % self.labels) \
            .replace(',}', f',{self.labels}}}' if self.labels else '}')

    def _get(self, path, **params):
        url = f'{self.url}/api/v1/{path}?{urllib.parse.urlencode(params)}'
        try:
            with urllib.request.urlopen(url, timeout=self.timeout) as r:
                answer = json.load(r)
        except urllib.error.HTTPError as e:
            e.close()
            raise StatsError(f'Prometheus refuses the query (status {e.code})') from None
        except (OSError, ValueError) as e:
            # The address may be internal: only the kind of problem goes to the browser
            raise StatsError(f'Prometheus does not answer ({type(e).__name__})') from None
        if answer.get('status') != 'success':
            raise StatsError('Prometheus refuses the query')
        return answer['data']['result']

    def now(self):
        """Current values"""
        with ThreadPoolExecutor(8) as pool:
            single = {k: pool.submit(self._get, 'query', query=self._query(q)) for k, q in SINGLE.items()}
            many = {k: (label, pool.submit(self._get, 'query', query=self._query(q)))
                    for k, (label, q) in PER_LABEL.items()}
            out = {k: _number(f.result()[0]['value'][1]) if f.result() else None for k, f in single.items()}
            for k, (label, f) in many.items():
                out[k] = {r['metric'].get(label, ''): _number(r['value'][1]) for r in f.result()}
        return out

    def traffic(self, span, end):
        """Bits per second per interface over time"""
        seconds, step = RANGES[span]
        end = int(end) // step * step
        window = f'[{max(300, step)}s]'
        out = {}
        for key, metric in (('rx', 'receive'), ('tx', 'transmit')):
            query = self._query(f'rate(node_network_{metric}_bytes_total{{}}{window}) * 8')
            for r in self._get('query_range', query=query, start=end - seconds, end=end, step=step):
                points = {int(t): _number(v) for t, v in r['values']}
                series = out.setdefault(r['metric'].get('device', ''), {})
                series[key] = [points.get(t) for t in range(end - seconds, end + 1, step)]
        return {'times': list(range(end - seconds, end + 1, step)), 'interfaces': out}


def _number(text):
    value = float(text)
    return value if value == value and abs(value) != float('inf') else None
