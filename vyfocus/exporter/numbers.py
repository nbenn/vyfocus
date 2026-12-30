"""What the router is doing right now: rule counters, DHCP leases, VPNs, services, disk.

Each function reads one part. Those in QUICK cost next to nothing. For the others, `show` runs one of the scripts behind
the `show` commands of VyOS with --raw. Each of these takes 0.1 to 0.2 s of CPU time, so they run rarely, and only for
what is in use: `active` tells whether a unit of systemd runs.
"""
import csv
import datetime
import json
import os
import re
import socket
import subprocess

from ..config import ConfigError
from .shape import SHAPE, clean

OP_MODE = '/usr/libexec/vyos/op_mode/'
PERSISTENT = '/usr/lib/live/mount/persistence'
HOOKS = {'FWD': 'forward', 'INP': 'input', 'OUT': 'output', 'PRE': 'prerouting'}
ACTIONS = ('accept', 'drop', 'reject', 'jump', 'return', 'queue', 'flow', 'synproxy')
VRRP = {0: 'starting', 1: 'backup', 2: 'master', 3: 'fault'}
UNITS = (
    'accel-ppp@ipoe.service', 'accel-ppp@l2tp.service', 'accel-ppp@pppoe.service', 'accel-ppp@pptp.service',
    'accel-ppp@sstp.service', 'avahi-daemon.service', 'blackbox_exporter.service', 'chrony*', 'conntrackd.service',
    'conserver-server.service', 'ddclient*', 'frr.service', 'frr_exporter.service', 'haproxy.service',
    'hsflowd.service', 'igmpproxy.service', 'isc-dhcp-relay.service', 'isc-dhcp-relay6*', 'isc-kea-dhcp4-server*',
    'isc-kea-dhcp6-server*', 'keepalived.service', 'lldpd.service', 'ndppd.service', 'nginx.service',
    'node_exporter.service', 'ocserv.service', 'openvpn@*', 'pdns-recursor*', 'radvd*', 'snmpd.service',
    'squid.service', 'ssh.service', 'ssh@*', 'strongswan.service', 'stunnel.service', 'suricata.service',
    'telegraf.service', 'tftpd@*', 'udp-broadcast-relay@*', 'vyos-domain-resolver.service',
    'vyos-wan-load-balance.service', 'zabbix-agent2.service')


def run(*command):
    """Output of a command, None if it fails. The task scheduler looks for commands in /usr/bin and /bin only"""
    if command[0] in WITHOUT_PROCESS:
        try:
            return WITHOUT_PROCESS[command[0]](*command[1:])
        except (OSError, ValueError):
            return None
    paths = {**os.environ, 'PATH': os.environ.get('PATH', '/usr/bin:/bin') + ':/usr/sbin:/sbin'}
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL, env=paths)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def _cat(path):
    with open(path, encoding='utf-8', errors='replace') as f:
        return f.read()


def _kea(family, command):
    """Asks the DHCP server, as VyOS does it (kea.py there)"""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(f'/run/kea/dhcp{family}-ctrl-socket')
        s.sendall(json.dumps({'command': command}).encode())
        answer = b''
        while data := s.recv(65536):
            answer += data
    return answer.decode()


WITHOUT_PROCESS = {'cat': _cat, 'kea': _kea}


def collect(run=run, before=None, quick=None):
    """-> (what could be read, names of the parts that gave an answer this program doesn't understand)

    before: such an answer. Then only the parts in `quick` are read again (QUICK if left out), and of these the ones that had something"""
    out, failed = ({}, []) if before is None else (dict(before[0]), list(before[1]))

    def show(script, *args):
        return _json(run(OP_MODE + script, *args, '--raw'))

    def active(unit, *others):
        return any(u['unit'].startswith(unit) and u['state'] in ('active', *others) for u in out.get('units', []))
    for name, part in PARTS.items():
        if before is not None and (name not in (quick or QUICK) or before[0].get(name) in (None, [])):
            continue
        out.pop(name, None)
        try:
            found = part(run, show, active)
            if not (found is None or found is False or found == {} or found == ''):
                out |= clean({name: found}, SHAPE)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError, ConfigError):
            failed.append(name)  # another version of VyOS may answer differently; the other parts still count
    return out, failed


def _json(text):
    return None if text is None else json.loads(text)


def version(run, show, active):
    found = _json(run('cat', '/usr/share/vyos/version.json'))
    return found and found['version']


def uptime(run, show, active):
    text = run('cat', '/proc/uptime')
    return text and float(text.split()[0])


def disk(run, show, active):
    text = run('df', '-Pk', PERSISTENT)
    if not text:
        return None
    size, used = text.splitlines()[1].split()[1:3]
    return {'size': int(size) * 1024, 'used': int(used) * 1024}


def memory(run, show, active):
    found = {k: int(v) * 1024 for k, v in re.findall(r'^(MemTotal|MemAvailable): +(\d+) kB', run('cat', '/proc/meminfo') or '', re.M)}
    return found and {'total': found['MemTotal'], 'available': found['MemAvailable']}


def load(run, show, active):
    """Over 5 minutes"""
    text = run('cat', '/proc/loadavg')
    return text and float(text.split()[1])


def cores(run, show, active):
    return len(re.findall(r'^cpu\d', run('cat', '/proc/stat') or '', re.M)) or None


def processor(run, show, active):
    found = re.match(r'cpu +(.+)', run('cat', '/proc/stat') or '')
    if not found:
        return None
    user, nice, system, idle, waiting, *more = (int(x) / 100 for x in found[1].split())
    return {'busy': round(user + nice + system + sum(more[:3]), 2), 'idle': round(idle + waiting, 2)}


def interfaces(run, show, active):
    lines = (line.split(':') for line in (run('cat', '/proc/net/dev') or '').splitlines()[2:])
    found = [(name.strip(), numbers.split()) for name, numbers in lines]
    return [{'name': name, 'received': int(n[0]), 'sent': int(n[8])} for name, n in found if name != 'lo'] or None


def rules(run, show, active):
    """VyOS marks each nftables rule with the hook, rule set and number it comes from. Without the content of sets (-t),
    a blocklist can have hundreds of thousands of entries"""
    answers = [(f, _json(run('nft', '-j', '-t', 'list', 'table', table, 'vyos_filter')))
               for f, table in (('ipv4', 'ip'), ('ipv6', 'ip6'))]
    out = []
    for family, answer in answers:
        for entry in (answer or {}).get('nftables', []):
            rule = entry.get('rule', {})
            parts = rule.get('expr', [])
            counter = next((e['counter'] for e in parts if isinstance(e.get('counter'), dict)), None)
            found = re.fullmatch(r'(?:ipv[46]-)?(FWD|INP|OUT|PRE|NAM)-(.+?)(?:-(\d+)| default-action \w+)',
                                 rule.get('comment', ''))
            if counter and found:
                hook, name, number = found.groups()
                out.append({'family': family, 'ruleset': f'{HOOKS[hook]} {name}' if hook in HOOKS else name,
                            'rule': number or 'default', 'packets': counter['packets'], 'bytes': counter['bytes'],
                            'action': next((a for e in parts for a in ACTIONS if a in e), '')})
    return out if any(a is not None for _, a in answers) else None


def lists(run, show, active):
    """Address lists from the internet, `firewall group remote-group`. VyOS keeps each as a file"""
    files = run('find', '/config/firewall', '-name', 'R_*.txt', '-printf', '%T@ %p\\n')
    out = []
    for line in (files or '').splitlines():
        time, path = line.split(' ', 1)
        count = run('awk', '/^[ \\t]*[0-9a-fA-F]*[.:]/ {n++} END {print n + 0}', path)
        out.append({'name': os.path.basename(path)[2:-4], 'entries': int(count or 0), 'updated': float(time)})
    return out or None


def leases(run, show, active):
    out, known = [], False
    for family in '46':
        found, config = (_json(run('kea', family, c)) for c in (f'lease{family}-get-all', 'config-get'))
        if not found or not config:
            continue
        known = True
        pools = {s['id']: n['name'] for n in config['arguments'][f'Dhcp{family}'].get('shared-networks', [])
                 for s in n.get(f'subnet{family}', [])}
        # The result is 3 if there are none. State 0 is an active lease
        out += [{'address': x['ip-address'] + (f"/{x['prefix-len']}" if x.get('type') == 'IA_PD' else ''),
                 'name': x.get('hostname', '').rstrip('.'), 'mac': x.get('hw-address', ''), 'pool': pools.get(x['subnet-id'], ''),
                 'end': x['cltt'] + x['valid-lft']} for x in found.get('arguments', {}).get('leases', []) if x['state'] == 0]
    return out if known else None


def wireguard(run, show, active):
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


def ipsec(run, show, active):
    found = active('strongswan') and show('ipsec.py', 'show_connections')
    return found and [{'name': c['ike_connection_name'], 'up': c['ike_connection_state'] == 'up',
                       'tunnels': [{'name': t['name'], 'up': t['state'] == 'up'} for t in c['children']]} for c in found]


def openvpn(run, show, active):
    if not active('openvpn@', 'failed', 'activating', 'inactive'):
        return None
    answers = [show('openvpn.py', 'show', '--mode', m) for m in ('server', 'client', 'site_to_site')]
    if answers == [None] * 3:
        return None
    return [{'interface': x['intf'], 'up': x['state'].upper() in ('UP', 'UNKNOWN'), 'clients': [
        {'name': c['name'], 'address': c['remote_host'], 'tunnel': c['tunnel'], 'since': c['online_since'],
         'received': c['rx_bytes'], 'sent': c['tx_bytes']} for c in x['clients']]} for a in answers for x in a or []]


def vrrp(run, show, active):
    found = active('keepalived') and show('vrrp.py', 'show_summary')
    return found and [{'group': d['iname'], 'interface': d['ifp_ifname'], 'state': VRRP.get(d['state'], 'unknown'),
                       'priority': d['effective_priority'], 'since': float(d['last_transition'])}
                      for d in (x['data'] for x in found)]


def units(run, show, active):
    text = run('systemctl', 'show', '--timestamp=unix',
               '--property=Id,LoadState,ActiveState,ActiveEnterTimestamp', *UNITS)
    if text is None:
        return None
    out = {}
    for block in text.split('\n\n'):
        entry = dict(line.partition('=')[::2] for line in block.splitlines())
        if entry.get('LoadState') == 'loaded':
            out[entry['Id']] = {'unit': entry['Id'], 'state': entry['ActiveState'],
                                'since': int(entry.get('ActiveEnterTimestamp', '').strip('@') or 0)}
    return list(out.values())


def dns(run, show, active):
    if not active('pdns-recursor'):
        return None
    lines = (line.split('\t') for line in (run('rec_control', 'get-all') or '').splitlines())
    found = {x[0]: x[1] for x in lines if len(x) == 2}
    return found and {name: int(found[key]) for name, key in (
        ('questions', 'questions'), ('hits', 'cache-hits'), ('misses', 'cache-misses'), ('failed', 'servfail-answers'),
        ('asked', 'all-outqueries'), ('timeouts', 'outgoing-timeouts'))}


def dynamic_dns(run, show, active):
    found = active('ddclient') and show('dns.py', 'show_dynamic_status')
    return found and [{'host': x.get('host', ''), 'address': x.get(ip, ''), 'updated': x.get('mtime', ''),
                       'good': x.get(f'status-{ip}') in ('good', 'nochg')}
                      for x in found for ip in ('ipv4', 'ipv6') if x.get(f'status-{ip}')]


def ranges(run, show, active):
    found = active('isc-kea-dhcp4') and show('dhcp.py', 'show_server_pool_statistics', '--family', 'inet')
    return found and [{'name': x['pool'], 'size': x['size'], 'used': x['leases']} for x in found]


def clock(run, show, active):
    text = active('chrony') and run('chronyc', '-c', 'tracking')
    if not text:
        return None
    row = next(csv.reader(text.splitlines()))
    return {'source': row[1], 'offset': float(row[4]), 'good': row[13] != 'Not synchronised'}


def certificates(run, show, active):
    """The script has no --raw for these: rows of a table with the name first and the start and end in the middle"""
    text = run('/usr/libexec/vyos/op_mode/pki.py', 'show_certificate')
    if text is None:
        return None
    moment = r'(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)'
    found = re.findall(rf'^(\S+) .*?{moment}\S* +{moment}', text, re.M)
    return [{'name': name, 'until': int(datetime.datetime.fromisoformat(end + '+00:00').timestamp())} for name, _, end in found]


def backends(run, show, active):
    found = active('haproxy') and show('load-balancing_haproxy.py', 'show')
    rows = [{k: v for field in row for k, v in field['name'].items()} for row in (found or {}).get('server', [])]
    return [{'backend': r['pxname'], 'server': r['svname'], 'state': r['status']} for r in rows] or None


def uplinks(run, show, active):
    found = active('vyos-wan-load-balance') and show('load-balancing_wan.py', 'show_summary')
    return found and [{'interface': name, 'up': bool(x['state'])} for name, x in found.items()]


def containers(run, show, active):
    found = show('container.py', 'show_container')
    return found and [{'name': x['Names'][0], 'state': x['State']} for x in found]


def sessions(run, show, active):
    """Only how many"""
    out = []
    for server in ('l2tp', 'sstp', 'pptp', 'pppoe', 'ipoe'):
        found = active(f'accel-ppp@{server}') and show('accelppp.py', 'show_sessions', '--protocol', server)
        if found is not None and found is not False:
            out.append({'server': server, 'count': len(found)})
    found = active('ocserv') and show('openconnect.py', 'show_sessions')
    if found is not None and found is not False:
        out.append({'server': 'openconnect', 'count': len(found)})
    return out or None


def neighbors(run, show, active):
    if not active('frr'):
        return None
    out = {}

    def add(protocol, address, up, state):
        old = out.get((protocol, address))
        if not old or old['up']:  # one address can have several families
            out[protocol, address] = {'protocol': protocol, 'address': address, 'up': up, 'state': str(state)}
    for family in _frr(run, 'show bgp summary json', {}).values():
        for address, peer in family.get('peers', {}).items() if isinstance(family, dict) else ():
            add('BGP', address, peer['state'] == 'Established', peer['state'])
    for address, found in _frr(run, 'show ip ospf neighbor json', {}).get('neighbors', {}).items():
        for peer in found if isinstance(found, list) else [found]:
            state = peer.get('nbrState') or peer.get('state', '')
            add('OSPF', address, state.startswith(('Full', '2-Way')), state)
    for peer in _frr(run, 'show bfd peers json', []):
        add('BFD', peer['peer'], peer['status'] == 'up', peer['status'])
    return list(out.values())


def _frr(run, command, nothing):
    try:
        found = json.loads(run('vtysh', '-c', command) or 'null')
    except ValueError:  # a sentence, if the protocol is not in use
        return nothing
    return found if isinstance(found, type(nothing)) else nothing


def suricata(run, show, active):
    """How many rules it has, and when they were fetched. VyOS only does that when it is told to"""
    if not active('suricata'):
        return None
    path = '/var/lib/suricata/rules/suricata.rules'
    time = run('find', '/var/lib/suricata', '-path', path, '-printf', '%T@')
    if not time:
        return None if time is None else {'rules': 0}
    return {'rules': int(run('awk', '/^(alert|drop|reject) /{n++} END{print n+0}', path)), 'updated': float(time)}


def unsaved(run, show, active):
    """A commit since the start that is newer than the file with the saved config"""
    saved = run('stat', '-c', '%Y', '/config/config.boot')
    boot = re.search(r'^btime (\d+)', run('cat', '/proc/stat') or '', re.M)
    log = run('cat', '/config/archive/commits')
    if not saved or not boot or log is None:
        return None
    commits = [line.strip('|\n').split('|') for line in log.splitlines()]
    times = [int(c[0]) for c in commits if len(c) == 4 and c[0].isdigit() and 'init' not in c[2] and 'boot' not in c[2]]
    return min((t for t in times if t > max(int(saved), int(boot[1]))), default=0)


def update(run, show, active):
    """VyOS looks twice a day if the config says so, and leaves a note for people who log in"""
    found = re.search(r'Update available: (?:\x1b\[[\d;]*m)?([\w.+-]+)', run('cat', '/run/motd.d/10-vyos-update') or '')
    return found and found[1]


# `units` first, others look at it
PARTS = {f.__name__: f for f in (units, version, uptime, memory, load, cores, processor, interfaces, disk, rules, lists, leases, wireguard, ipsec,
                                 openvpn, vrrp, dns, dynamic_dns, ranges, clock, certificates, backends, uplinks, containers,
                                 sessions, neighbors, suricata, unsaved, update)}
LIVE = ('uptime', 'memory', 'processor', 'interfaces', 'rules')  # while somebody looks
QUICK = (*LIVE, 'load', 'leases', 'wireguard', 'dns', 'clock', 'neighbors', 'unsaved', 'update')
