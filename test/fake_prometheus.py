"""A Prometheus with invented numbers for two routers, gateway and gateway2.

For the tests, and to try the web page: python3 -m test.fake_prometheus
"""
import json
import math
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingTCPServer

SINGLE = {
    'time() - node_boot_time_seconds': 1_983_600, '100 * (1 - avg(rate(node_cpu_seconds_total': 7.4,
    'count(node_cpu_seconds_total': 4, 'node_load5': 0.31,
    'node_memory_MemTotal_bytes{L} - ': 1.31 * 2 ** 30, 'node_memory_MemTotal_bytes': 7.7 * 2 ** 30,
    'node_nf_conntrack_entries{': 1843, 'node_nf_conntrack_entries_limit': 262144,
}
DEVICES = {'eth0': 1, 'eth1': 0.8, 'eth1.20': 0.35, 'eth1.30': 0.12, 'eth1.40': 0.08, 'wg0': 0.02}
PEERS = {'198.51.100.11': (1, 14, 812_000), '198.51.100.12': (0, 0, 0)}


def rate(device, metric, t):
    """Some waves with bursts, the same for the same time"""
    sent = 'transmit' in metric
    base = 1 + math.sin(t / 5400) + 0.5 * math.sin(t / 700 + sent) + 0.25 * math.sin(t / 190)
    burst = 9 * max(0, math.sin(t / 2300 + 2 * sent)) ** 12
    return DEVICES[device] * (1.9 + base + burst) * (1.2e6 if sent else 7e6)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        params = dict(urllib.parse.parse_qsl(url.query))
        query = params['query']
        self.server.queries.append(query)
        # Every metric has to be limited to the router
        metrics = len(re.findall(r'\b(?:node|frr)_\w+', query))
        routers = re.findall(r'node="([^"]*)"', query)
        if self.server.broken or len(routers) != metrics or len(set(routers)) != 1:
            return self.answer({'status': 'error', 'error': 'bad query'}, 400)
        size = {'gateway': 1, 'gateway2': 0.1}.get(routers[0])
        if size is None:
            return self.answer(self.result([]))
        if url.path == '/api/v1/query_range':
            start, end, step = (int(params[k]) for k in ('start', 'end', 'step'))
            return self.answer(self.result([
                {'metric': {'device': d}, 'values': [[t, str(size * rate(d, query, t))] for t in range(start, end + 1, step)]}
                for d in DEVICES]))
        rows = self.now(re.sub('node="[^"]*"', 'L', query))
        if 'rate(' in query or 'entries{' in query or 'load' in query:
            rows = [r | {'value': [r['value'][0], str(round(size * float(r['value'][1]), 0 if 'entries{' in query else 2))]} for r in rows]
        self.answer(self.result(rows))

    @staticmethod
    def result(rows):
        return {'status': 'success', 'data': {'result': rows}}

    @staticmethod
    def now(query):
        t = int(time.time())
        if 'node_network_carrier' in query or '_errs_total' in query:
            return [{'metric': {'device': d}, 'value': [t, str(int('carrier' in query))]} for d in DEVICES]
        if 'node_network' in query:
            return [{'metric': {'device': d}, 'value': [t, str(rate(d, query, t))]} for d in DEVICES]
        if 'frr_bgp' in query:
            i = 0 if 'state' in query else 1 if 'prefixes' in query else 2
            return [{'metric': {'peer': p}, 'value': [t, str(v[i])]} for p, v in PEERS.items()]
        return next(([{'metric': {}, 'value': [t, str(v)]}] for k, v in SINGLE.items() if query.startswith(k)), [])

    def answer(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(ThreadingTCPServer):  # HTTPServer looks up the name of the machine, which can take seconds
    allow_reuse_address = daemon_threads = True
    request_queue_size = 50


def serve(port=0):
    server = Server(('127.0.0.1', port), Handler)
    server.queries, server.broken = [], False
    return server


if __name__ == '__main__':
    print('http://127.0.0.1:9099')
    serve(9099).serve_forever()
