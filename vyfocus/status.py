"""What a router is doing right now: rule counters, DHCP leases, VPNs, VRRP, disk. And what has happened, see events.py.

`collect` runs on the router and only reads. It uses the same scripts as the
`show` commands of VyOS. `clean` keeps the fields in SHAPE and nothing else, on
the router and again on the server, so keys cannot get into it by accident.
A part that is missing could not be read, usually because it isn't configured.
"""
import functools
import json
import os
import re
import subprocess
import time

from . import events, services
from .config import ConfigError
from .services import FLAG, NUMBER, TEXT

TIMES = {'count': NUMBER, 'first': NUMBER, 'last': NUMBER}
SHAPE = {
    'version': TEXT, 'uptime': NUMBER, 'disk': {'size': NUMBER, 'used': NUMBER},
    # Counters start at 0 whenever VyOS loads the firewall, so after every change of it
    'rules': [{'family': TEXT, 'ruleset': TEXT, 'rule': TEXT, 'packets': NUMBER, 'bytes': NUMBER}],
    'leases': [{'address': TEXT, 'name': TEXT, 'mac': TEXT, 'pool': TEXT, 'end': NUMBER}],
    'wireguard': [{'interface': TEXT, 'public_key': TEXT, 'endpoint': TEXT, 'handshake': NUMBER,
                   'received': NUMBER, 'sent': NUMBER}],
    'ipsec': [{'name': TEXT, 'up': FLAG, 'tunnels': [{'name': TEXT, 'up': FLAG}]}],
    'openvpn': [{'interface': TEXT, 'up': FLAG, 'clients': [
        {'name': TEXT, 'address': TEXT, 'tunnel': TEXT, 'since': TEXT, 'received': TEXT, 'sent': TEXT}]}],
    'vrrp': [{'group': TEXT, 'interface': TEXT, 'state': TEXT, 'priority': NUMBER, 'since': NUMBER}],
    **services.SHAPE,
    # Counted by hour, see events.py
    'hours': [{'hour': NUMBER, 'interface': TEXT, **TIMES}],
    'blocked': [{'hour': NUMBER, 'family': TEXT, 'ruleset': TEXT, 'rule': TEXT, 'in': TEXT, 'out': TEXT, 'source': TEXT,
                 'target': TEXT, 'protocol': TEXT, 'port': TEXT, **TIMES}],
    'alerts': [{'hour': NUMBER, 'name': TEXT, 'id': NUMBER, 'category': TEXT, 'severity': NUMBER, 'interface': TEXT,
                'source': TEXT, 'target': TEXT, 'protocol': TEXT, 'port': TEXT, **TIMES}],
    'events': [{'kind': TEXT, 'bad': FLAG, 'text': TEXT, **TIMES}],
}
EVENTS = ('hours', 'blocked', 'alerts', 'events')
MOST = 20_000  # entries in a list
OP_MODE = '/usr/libexec/vyos/op_mode/'
HOOKS = {'FWD': 'forward', 'INP': 'input', 'OUT': 'output', 'PRE': 'prerouting'}
VRRP = {0: 'starting', 1: 'backup', 2: 'master', 3: 'fault'}


def clean(data, shape=None):
    """Only what SHAPE has; ConfigError if something has the wrong type"""
    shape = SHAPE if shape is None else shape
    if isinstance(shape, dict):
        if not isinstance(data, dict):
            raise ConfigError('this is not a status')
        return {k: clean(data[k], s) for k, s in shape.items() if data.get(k) is not None}
    if isinstance(shape, list):
        if not isinstance(data, list) or len(data) > MOST:
            raise ConfigError('this is not a status')
        return [clean(x, shape[0]) for x in data]
    if shape == TEXT and isinstance(data, str):
        return data[:200]
    if shape == FLAG and isinstance(data, bool):
        return data
    if shape == NUMBER and isinstance(data, (int, float)) and not isinstance(data, bool) and abs(data) < 1e18:
        return data
    raise ConfigError('this is not a status')


def run(*command):
    """Output of a command, None if it fails. The task scheduler looks for commands in /usr/bin and /bin only"""
    paths = {**os.environ, 'PATH': os.environ.get('PATH', '/usr/bin:/bin') + ':/usr/sbin:/sbin'}
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL, env=paths)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def collect(run=run, now=None):
    out = {}

    def show(script, *args):
        return _show(run, script, *args)

    def active(unit):
        return any(u['unit'].startswith(unit) and u['state'] == 'active' for u in out.get('units', []))
    tables = functools.cache(lambda: _tables(run))
    parts = {'version': _version, 'uptime': _uptime, 'disk': _disk, 'rules': lambda run: _rules(tables()),
             'lists': lambda run: _lists(run, tables()), 'leases': _leases,
             'wireguard': _wireguard, 'ipsec': _ipsec, 'openvpn': _openvpn, 'vrrp': _vrrp}
    for name, part in [*parts.items(), *services.PARTS.items()]:
        try:
            found = part(run) if name in parts else part(run, show, active)
            if found is not None and found is not False:
                out |= clean({name: found})
        except (ValueError, KeyError, IndexError, TypeError, AttributeError, ConfigError):
            pass  # another version of VyOS may answer differently; the other parts still count
    return out | clean(events.collect(run, time.time() if now is None else now))


def _json(text):
    return None if text is None else json.loads(text)


def _show(run, script, *args):
    return _json(run(OP_MODE + script, *args, '--raw'))


def _version(run):
    found = _show(run, 'version.py', 'show')
    return found and found['version']


def _uptime(run):
    text = run('cat', '/proc/uptime')
    return text and float(text.split()[0])


def _disk(run):
    text = run('df', '-Pk', '/usr/lib/live/mount/persistence')
    if not text:
        return None
    size, used = text.splitlines()[1].split()[1:3]
    return {'size': int(size) * 1024, 'used': int(used) * 1024}


def _tables(run):
    return [(f, _json(run('nft', '-j', 'list', 'table', table, 'vyos_filter'))) for f, table in (('ipv4', 'ip'), ('ipv6', 'ip6'))]


def _lists(run, tables):
    """Address lists from the internet, `firewall group remote-group`. VyOS keeps each as a file and loads it into two sets"""
    sizes = {}
    for _, answer in tables:
        for entry in (answer or {}).get('nftables', []):
            found = re.fullmatch(r'R6?_(.+)', entry.get('set', {}).get('name', ''))
            if found:
                sizes[found[1]] = sizes.get(found[1], 0) + len(entry['set'].get('elem', []))
    files = run('find', '/config/firewall', '-name', 'R_*.txt', '-printf', '%f %T@\\n') if sizes else ''
    times = {name[2:-4]: float(time) for name, time in (line.split() for line in (files or '').splitlines())}
    return [{'name': n, 'entries': size, **({'updated': times[n]} if n in times else {})} for n, size in sizes.items()] or None


def _rules(answers):
    """VyOS marks each nftables rule with the hook, rule set and number it comes from"""
    out = []
    for family, answer in answers:
        for entry in (answer or {}).get('nftables', []):
            rule = entry.get('rule', {})
            counter = next((e['counter'] for e in rule.get('expr', []) if isinstance(e.get('counter'), dict)), None)
            found = re.fullmatch(r'(?:ipv[46]-)?(FWD|INP|OUT|PRE|NAM)-(.+?)(?:-(\d+)| default-action \w+)',
                                 rule.get('comment', ''))
            if counter and found:
                hook, name, number = found.groups()
                out.append({'family': family, 'ruleset': f'{HOOKS[hook]} {name}' if hook in HOOKS else name,
                            'rule': number or 'default', 'packets': counter['packets'], 'bytes': counter['bytes']})
    return out if any(a is not None for _, a in answers) else None


def _leases(run):
    answers = [_show(run, 'dhcp.py', 'show_server_leases', '--family', f) for f in ('inet', 'inet6')]
    if answers == [None, None]:
        return None

    def text(value):
        return '' if value in (None, '-') else str(value)
    return [{'address': x['ip'], 'name': text(x.get('hostname')), 'mac': text(x.get('mac')),
             'pool': text(x.get('pool')), 'end': x.get('end')} for a in answers for x in a or []
            if x.get('state', 'active') == 'active']


def _wireguard(run):
    # Not `wg show all dump`, which has the private keys
    tables = {}
    for what in ('latest-handshakes', 'transfer', 'endpoints'):
        text = run('wg', 'show', 'all', what)
        if text is None:
            return None
        tables[what] = {tuple(w[:2]): w[2:] for w in (line.split('\t') for line in text.splitlines()) if len(w) > 2}
    out = []
    for (interface, key), (handshake,) in tables['latest-handshakes'].items():
        received, sent = tables['transfer'].get((interface, key), (0, 0))
        endpoint = tables['endpoints'].get((interface, key), [''])[0]
        out.append({'interface': interface, 'public_key': key, 'endpoint': endpoint.replace('(none)', ''),
                    'handshake': int(handshake), 'received': int(received), 'sent': int(sent)})
    return out


def _ipsec(run):
    found = _show(run, 'ipsec.py', 'show_connections')
    return found and [{'name': c['ike_connection_name'], 'up': c['ike_connection_state'] == 'up',
                       'tunnels': [{'name': t['name'], 'up': t['state'] == 'up'} for t in c['children']]} for c in found]


def _openvpn(run):
    answers = [_show(run, 'openvpn.py', 'show', '--mode', m) for m in ('server', 'client', 'site_to_site')]
    if answers == [None] * 3:
        return None
    return [{'interface': x['intf'], 'up': x['state'].upper() in ('UP', 'UNKNOWN'), 'clients': [
        {'name': c['name'], 'address': c['remote_host'], 'tunnel': c['tunnel'], 'since': c['online_since'],
         'received': c['rx_bytes'], 'sent': c['tx_bytes']} for c in x['clients']]} for a in answers for x in a or []]


def _vrrp(run):
    found = _show(run, 'vrrp.py', 'show_summary')
    return found and [{'group': d['iname'], 'interface': d['ifp_ifname'], 'state': VRRP.get(d['state'], 'unknown'),
                       'priority': d['effective_priority'], 'since': float(d['last_transition'])}
                      for d in (x['data'] for x in found)]
