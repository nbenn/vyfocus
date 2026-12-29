"""What has happened on a router: blocked packets, alerts of Suricata, logins, config changes, connections, health.

`collect` runs on the router and reads its journal. It covers the hour before this one and
this one so far, so nothing is lost if a report doesn't arrive. `merge` adds that to what
the server has, `summary` answers the questions of the page and of an LLM.

Only sentences composed here, the names of alerts, and the addresses of blocked packets and alerts leave the router,
never lines of the log.
"""
import datetime
import ipaddress
import json
import os
import re

from .firewall import Firewall, interface_in
from .model import Names, zones_section
from .rules import PROTOCOLS

HOUR, KEEP = 3600, 7 * 86400
LINES = 50_000  # of the journal, the newest
PER_HOUR = 100  # kinds of blocked packets and of alerts with details, the most frequent. `hours` counts all of them
MOST_EVENTS, MOST_DEVICES = 2000, 5000

HOOKS = {'FWD': 'forward', 'INP': 'input', 'OUT': 'output', 'PRE': 'prerouting'}
NUMBERS = {str(n): name for name, n in PROTOCOLS.items()}
STATES = {'INV': 'invalid', 'EST': 'established', 'REL': 'related'}

# (part of the unit, pattern, kind, is it a problem, sentence). The first that fits counts
MESSAGES = [(unit, re.compile(pattern), kind, bad, text) for unit, pattern, kind, bad, text in (
    ('ssh', r'^Accepted \S+ for (\S+) from (\S+) port', 'login', False, '{0} logged in from {1}'),
    # No name if there is no such user: people type passwords there by mistake
    ('ssh', r'^Invalid user .*from (\S+) port \d+$', 'login', True, 'failed login from {0}, no such user'),
    ('ssh', r'^Failed \S+ for (?!invalid user)(\S+) from (\S+) port', 'login', True, 'failed login as {0} from {1}'),
    ('ssh', r'^Connection (?:closed|reset) by authenticating user (\S+) (\S+) port', 'login', True,
     'login as {0} from {1} given up'),
    ('sshguard', r'Blocking "([0-9a-fA-F.:]+)\S*" for', 'login', True, '{0} shut out after attacks on SSH'),
    ('frr', r'%ADJCHANGE: neighbor ([^\s(]+)\S* in vrf \S+ Up', 'connection', False, 'BGP neighbour {0} up'),
    ('frr', r'%ADJCHANGE: neighbor ([^\s(]+)\S* in vrf \S+ Down ?(.*)', 'connection', True, 'BGP neighbour {0} down: {1}'),
    ('frr', r'AdjChg: Nbr ([^\s(]+)\S* on ([^\s:]+)\S* \S+ -> Full', 'connection', False, 'OSPF neighbour {0} on {1} up'),
    ('frr', r'AdjChg: Nbr ([^\s(]+)\S* on ([^\s:]+)\S* Full -> Down', 'connection', True, 'OSPF neighbour {0} on {1} down'),
    ('strongswan', r'IKE_SA (\S+?)\[\d+\] established between', 'connection', False, 'IPsec connection {0} up'),
    ('strongswan', r'deleting IKE_SA (\S+?)\[\d+\] between', 'connection', True, 'IPsec connection {0} closed'),
    ('strongswan', r'received (AUTHENTICATION_FAILED|NO_PROPOSAL_CHOSEN|TS_UNACCEPTABLE) notify', 'connection', True,
     'IPsec: the other side refuses, {0}'),
    ('strongswan', r'giving up after \d+ retransmits', 'connection', True, 'IPsec: the other side does not answer'),
    ('keepalived', r'\((\S+)\) Entering (MASTER|BACKUP) STATE', 'connection', False, 'VRRP group {0} is now {1}'),
    ('keepalived', r'\((\S+)\) Entering FAULT STATE', 'connection', True, 'VRRP group {0} has a fault'),
    ('ppp@', r'^local +IP address', 'connection', False, '{unit} connected'),
    ('ppp@', r'^Connection terminated', 'connection', True, '{unit} disconnected'),
    ('ppp@', r'authentication failed', 'connection', True, '{unit}: the provider refuses the login'),
    ('dhclient@', r'^No DHCPOFFERS received', 'connection', True, '{unit}: no answer from a DHCP server'),
    ('openvpn@', r'\[([^\]]+)\] Peer Connection Initiated with', 'connection', False, '{0} connected to {unit}'),
    ('openvpn@', r'TLS handshake failed|AUTH_FAILED', 'connection', True, '{unit}: a connection failed'),
    ('ocserv', r'main\[([^\]]+)\]:?\S* user logged in', 'connection', False, '{0} connected to OpenConnect'),
    ('ocserv', r'main\[([^\]]+)\]:?\S* user disconnected', 'connection', False, '{0} disconnected from OpenConnect'),
    ('kea-dhcp', r'ALLOC_ENGINE_V[46]_ALLOC_FAIL', 'health', True, 'DHCP: no free address for a device'),
    ('chrony', r"^Can't synchronise", 'health', True, 'the clock has no time server'),
    ('chrony', r'^System clock wrong by (\S+) seconds', 'health', True, 'the clock was wrong by {0} seconds'),
    ('kernel', r'Out of memory: Killed process \d+ \((.+?)\)', 'health', True, 'out of memory, {0} was stopped'),
    ('kernel', r'nf_conntrack: table full', 'health', True, 'too many connections, new ones are dropped'),
    ('kernel', r'I/O error, dev (\w+)', 'health', True, 'disk {0} has read or write errors'),
    ('kernel', r'EXT4-fs error \(device (\w+)\)', 'health', True, 'the file system on {0} is damaged'),
    ('kernel', r'temperature above threshold', 'health', True, 'the processor is too hot'),
    ('kernel', r'\b((?:eth|wlan|wwan)\d+):? (?:NIC )?[Ll]ink is (?:[Dd]own)', 'connection', True, '{0}: cable or link lost'),
    ('kernel', r'\b((?:eth|wlan|wwan)\d+):? (?:NIC )?[Ll]ink is (?:[Uu]p)', 'connection', False, '{0}: link is back'),
    ('systemd', r"^(\S+)\.service: Failed with result '([\w-]+)'", 'health', True, 'service {0} failed: {1}'),
)]
UNITS = ('ssh.service', 'ssh@*.service', 'sshguard.service', 'frr.service', 'strongswan.service', 'keepalived.service',
         'ppp@*.service', 'dhclient@*.service', 'openvpn@*.service', 'ocserv.service', 'isc-kea-dhcp*-server.service',
         'chrony.service')


# --- on the router ---------------------------------------------------------

def collect(run, now):
    """`hours`, `blocked`, `alerts` and `events`, each only if it could be read"""
    since = int(now) // HOUR * HOUR - HOUR
    kernel = _journal(run, since, '--dmesg')
    others = [_journal(run, since, *(x for u in UNITS for x in ('--unit', u))), _journal(run, since, '--identifier', 'systemd')]
    events, hours, blocked = {}, {}, {}
    for time, unit, text in kernel or []:
        packet = blocked_packet(text)
        if packet:
            hour = int(time) // HOUR * HOUR
            _count(hours, {'hour': hour, 'interface': packet['in']}, time)
            _count(blocked, {'hour': hour, **packet}, time)
    for entries in [kernel, *others]:
        for time, unit, text in entries or []:
            found = message(unit, text)
            if found:
                _count(events, found, time, int(time) // HOUR)
    for time, program in _errors(run, since):
        _count(events, {'kind': 'error', 'bad': False, 'text': f'{program[:60]} has logged errors'}, time, int(time) // HOUR)
    for time, text in _commits(run):
        _count(events, {'kind': 'config', 'bad': False, 'text': text}, time, time)
    alerts = _alerts(run, since)
    boot = re.search(r'^btime (\d+)', run('cat', '/proc/stat') or '', re.M)
    if boot:
        _count(events, {'kind': 'health', 'bad': False, 'text': 'the router started'}, int(boot[1]))
    return {**({} if kernel is None else {'hours': list(hours.values()), 'blocked': _top(blocked.values())}),
            **({} if alerts is None else {'alerts': alerts}),
            **({} if kernel is None and others == [None, None] else {'events': list(events.values())})}


def _alerts(run, since):
    """From the log that Suricata writes for programs, one JSON object in a line. None if there is none"""
    log = re.search(r'^ +filetype: (\S+).*\n +filename: (\S+)', run('cat', '/run/suricata/suricata.yaml') or '', re.M)
    if not log:
        return None
    if log[1] == 'syslog':
        entries = _journal(run, since, '--unit', 'suricata.service')
        if entries is None:
            return None
        lines = [text for _, _, text in entries]
    else:
        folder, name = os.path.split(os.path.join('/var/log/suricata', log[2]))
        # The file gets a new name when it is full, so there can be two for these hours
        files = run('find', folder, '-maxdepth', '1', '-name', name + '*', '-newermt', f'@{since}')
        if files is None:
            return None
        # The file can be large, with much else in it: awk keeps only the newest alerts
        text = run('awk', f'/"event_type":"alert"/ {{a[n++ % {LINES}] = $0}} '
                          f'END {{for (i = n > {LINES} ? n - {LINES} : 0; i < n; i++) print a[i % {LINES}]}}',
                   *files.splitlines()) if files else ''
        if text is None:
            return None
        lines = text.splitlines()
    table = {}
    for line in lines:
        try:
            entry = json.loads(line[line.index('{'):])
            time = datetime.datetime.fromisoformat(entry['timestamp']).timestamp()
            if entry['event_type'] != 'alert' or time < since:
                continue
            alert, protocol = entry['alert'], entry.get('proto', '').lower()
            ports = [entry[k] for k in ('src_port', 'dest_port') if entry.get(k)]
            _count(table, {
                'hour': int(time) // HOUR * HOUR, 'name': alert['signature'], 'id': alert['signature_id'],
                'category': alert.get('category') or '', 'severity': alert['severity'], 'interface': entry.get('in_iface', ''),
                # It writes IPv6 addresses with all their zeros
                **{k: str(ipaddress.ip_address(entry[x])) for k, x in (('source', 'src_ip'), ('target', 'dest_ip'))},
                'protocol': protocol,
                # An alert can be about a reply. The service has the lower port, nearly always
                'port': str(min(ports)) if ports else ''}, time)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return _top(table.values())


def _errors(run, since):
    """[(time, program)] of what programs themselves call an error. Without the text: it could be anything"""
    answer = run('journalctl', '--quiet', '--output=json', '--output-fields=SYSLOG_IDENTIFIER', '--priority=err',
                 f'--since=@{since}', f'--lines={LINES}')
    out = []
    for line in (answer or '').splitlines():
        try:
            entry = json.loads(line)
            out.append((int(entry['__REALTIME_TIMESTAMP']) / 1e6, str(entry['SYSLOG_IDENTIFIER'])))
        except (ValueError, KeyError, TypeError):
            continue
    return [(time, program) for time, program in out if not program.startswith('sshd')]  # see the logins


def _journal(run, since, *what):
    """[(time, unit or program, text)], None if it can't be read"""
    answer = run('journalctl', '--quiet', '--output=json', '--output-fields=MESSAGE,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER',
                 f'--since=@{since}', f'--lines={LINES}', *what)
    if answer is None:
        return None
    out = []
    for line in answer.splitlines():
        try:
            entry = json.loads(line)
            text, time = entry['MESSAGE'], int(entry['__REALTIME_TIMESTAMP']) / 1e6
        except (ValueError, KeyError, TypeError):
            continue
        if isinstance(text, str):  # anything that isn't plain text comes as a list of numbers
            unit = 'kernel' if '--dmesg' in what else 'systemd' if 'systemd' in what else entry.get('_SYSTEMD_UNIT', '')
            out.append((time, unit, text))
    return out


def blocked_packet(text):
    """The prefix comes from VyOS (nft_rule and nft_default_rule in its template.py), the rest from the kernel"""
    start = re.match(r'\[(?:(?:ipv[46])?-?(NAM-|FWD-|INP-|OUT-|PRE-|zone_)(.+)-(\d+|default)-[DR]'
                     r'|STATE-POLICY-(INV|EST|REL)-[DR])\] ?IN=', text)
    if not start:
        return None
    fields = {}
    for word in text[start.end() - 3:].split():
        key, equals, value = word.partition('=')
        if equals:
            fields.setdefault(key, value)  # the error of an ICMP packet has a second packet inside
    if 'SRC' not in fields:
        return None
    hook, name, rule, state = start.groups()
    hook = (hook or '').strip('-_')
    protocol = fields.get('PROTO', '').lower()
    return {
        'family': 'ipv6' if ':' in fields['SRC'] else 'ipv4',
        'ruleset': 'state-policy' if state else f'zone {name}' if hook == 'zone' else
                   f'{HOOKS[hook]} {name}' if hook in HOOKS else name,
        'rule': STATES[state] if state else rule,
        'in': fields.get('IN', ''), 'out': fields.get('OUT', ''), 'source': fields['SRC'],
        'target': fields.get('DST', ''), 'protocol': NUMBERS.get(protocol, protocol), 'port': fields.get('DPT', '')}


def message(unit, text):
    for part, pattern, kind, bad, sentence in MESSAGES:
        found = pattern.search(text) if part in unit else None
        if found:
            name = unit.partition('@')[2].removesuffix('.service')
            words = [g.lower() if g in ('MASTER', 'BACKUP') else g for g in found.groups()]
            return {'kind': kind, 'bad': bad, 'text': sentence.format(*words, unit=name).strip(': ')[:200]}
    return None


def _commits(run):
    """The commit log of VyOS: |time|user|how|comment|"""
    out = []
    for line in (run('cat', '/config/archive/commits') or '').splitlines()[:50]:
        parts = line.strip().strip('|').split('|')
        if len(parts) == 4 and parts[0].isdigit():
            time, user, how, comment = parts
            comment = '' if comment == 'commit' else ': ' + comment.replace('%%', '|')
            out.append((int(time), f'{user} changed the config ({how}){comment}'))
    return out


def _count(table, entry, time, more=None):
    found = table.setdefault((*entry.values(), more), {**entry, 'count': 0, 'first': time, 'last': time})
    found['count'] += 1
    found['first'], found['last'] = min(found['first'], time), max(found['last'], time)


def _top(blocked):
    kept, per_hour = [], {}
    for b in sorted(blocked, key=lambda b: (b.get('severity', 0), -b['count'])):  # 1 is the most severe
        per_hour[b['hour']] = per_hour.get(b['hour'], 0) + 1
        if per_hour[b['hour']] <= PER_HOUR:
            kept.append(b)
    return kept


# --- on the server ---------------------------------------------------------

def merge(log, report, leases, now, noticed=()):
    """The same hours are reported again and again: the higher count is the newer one.
    noticed: [(kind, bad, text)] that the server found by itself"""
    log = log or {}
    out = {'time': int(now)}
    for part in ('hours', 'blocked', 'alerts', 'events'):
        table = {}
        for entry in [*log.get(part, []), *report.get(part, [])]:
            key = tuple(v for k, v in entry.items() if k not in ('count', 'first', 'last'))
            if part == 'events':
                key += (int(entry['first']) // (1 if entry['kind'] == 'config' else HOUR),)
            old = table.get(key)
            table[key] = entry if not old else {**entry, 'count': max(old['count'], entry['count']),
                                                'first': min(old['first'], entry['first']),
                                                'last': max(old['last'], entry['last'])}
        out[part] = [e for e in table.values() if now - KEEP < e['last'] < now + HOUR]
    known = log.get('devices')
    seen = {x['mac']: x for x in leases if x.get('mac')}
    if known is not None:  # the first report only learns which devices there are
        noticed = [*noticed, *(('device', False, f"new device {x.get('name') or 'without a name'} ({mac}) got {x['address']}")
                               for mac, x in seen.items() if mac not in known)]
    for kind, bad, text in noticed:
        entry = {'kind': kind, 'bad': bad, 'text': text[:200], 'count': 1, 'first': int(now), 'last': int(now)}
        old = next((e for e in out['events'] if (e['kind'], e['text']) == (kind, entry['text'])
                    and e['first'] // HOUR == now // HOUR), None)
        if old:
            old.update(count=old['count'] + 1, last=int(now))
        else:
            out['events'].append(entry)
    out['devices'] = known if known is None and not seen else [*dict.fromkeys([*(known or []), *seen])][-MOST_DEVICES:]
    out['blocked'], out['alerts'] = _top(out['blocked']), _top(out['alerts'])
    out['events'] = sorted(out['events'], key=lambda e: e['last'])[-MOST_EVENTS:]
    return out


class _Words:
    """Names and zones for blocked packets"""

    def __init__(self, tree, leases):
        self.tree, self.firewall, self.names = tree, Firewall(tree), Names(tree)
        self.internet = [i for z in zones_section(self.firewall, tree) if z['internet'] for i in z['interfaces']]
        self.leased = {x['address']: x['name'] for x in leases if x.get('name')}

    def outside(self, interface):
        return any(interface_in(i, interface) for i in self.internet)

    def place(self, interface):
        zone = next((z.name for z in self.firewall.zones if z.real and any(
            interface_in(i, interface) for i in z.interfaces)), '')
        return zone or interface or 'router'

    def ruleset(self, entry):
        """VyOS cuts the name of a rule set in the log if the default action decides"""
        kind, _, cut = entry['ruleset'].rpartition(' ')
        known = self.tree.get('firewall', {})
        known = known.get('zone', {}) if kind == 'zone' else known.get(entry['family'], {}).get('name', {})
        if entry['rule'] != 'default' or cut in known or kind not in ('', 'zone'):
            return entry['ruleset']
        found = [n for n in known if n.startswith(cut)]
        return f'{kind} {found[0]}'.strip() if len(found) == 1 else entry['ruleset']

    def address(self, address):
        return {'text': address, 'name': self.names.item(address)['name'] or self.leased.get(address, '')}

    def rule(self, b):
        return {'family': b['family'], 'ruleset': self.ruleset(b), 'rule': b['rule']}

    def packet(self, b):
        return {'source': self.address(b['source']), 'target': self.address(b['target']), 'service': _service(b),
                'from': self.place(b['in']), 'to': self.place(b['out']), **self.rule(b)}


def _service(b):
    return f"{b['protocol']} {b['port']}".strip()


def packets_of(blocked, tree, leases):
    """Blocked packets one by one instead of in groups, for a single device"""
    words, table = _Words(tree, leases), {}
    for b in blocked:
        _add(table, words.packet(b), b)
    return _most(table, 100)


def alerts_of(alerts, tree, leases):
    """The same alert about the same two devices becomes one entry, the most severe first"""
    words, table = _Words(tree, leases), {}
    for a in alerts:
        _add(table, {k: a[k] for k in ('name', 'id', 'category', 'severity', 'interface')} | {
            'source': words.address(a['source']), 'target': words.address(a['target']), 'service': _service(a)}, a)
    return sorted(_most(table, 200), key=lambda a: a['severity'])


def summary(log, tree, leases, days, now):
    """The last days: `hours`, `events`, `alerts`, and `blocked` from the internet and from inside"""
    words = _Words(tree, leases)
    since = int(now) // HOUR * HOUR - days * 86400 + HOUR
    hours = {}
    for h in log['hours']:
        if h['hour'] >= since:
            total = hours.setdefault(h['hour'], {'hour': h['hour'], 'internet': 0, 'inside': 0})
            total['internet' if words.outside(h['interface']) else 'inside'] += h['count']
    sources, ports, inside, rules = {}, {}, {}, {}
    for b in log['blocked']:
        if b['hour'] < since:
            continue
        _add(rules, words.rule(b), b)
        if words.outside(b['in']):
            _add(sources, {'source': words.address(b['source'])}, b, _service(b))
            _add(ports, {'service': _service(b)}, b, b['source'])
        else:
            _add(inside, words.packet(b), b)
    return {'time': log['time'], 'since': since, 'hours': sorted(hours.values(), key=lambda h: h['hour']),
            'blocked': {'sources': _most(sources), 'ports': _most(ports), 'inside': _most(inside, 200), 'rules': _most(rules)},
            'alerts': alerts_of([a for a in log.get('alerts', []) if a['hour'] >= since], tree, leases),
            'internet': bool(words.internet), 'events': _together(e for e in log['events'] if e['last'] >= since)}


def _together(events):
    """The same thing in several hours becomes one entry, newest first; every config change stays"""
    table = {}
    for e in events:
        old = table.setdefault((e['kind'], e['text'], e['kind'] == 'config' and e['first']), {**e, 'count': 0})
        old['count'] += e['count']
        old['first'], old['last'] = min(old['first'], e['first']), max(old['last'], e['last'])
    return sorted(table.values(), key=lambda e: -e['last'])


def _add(table, entry, b, other=None):
    found = table.setdefault(str(entry), {**entry, 'count': 0, 'last': 0, 'others': {}})
    found['count'] += b['count']
    found['last'] = max(found['last'], b['last'])
    if other:
        found['others'][other] = found['others'].get(other, 0) + b['count']


def _most(table, most=25):
    """`others`: the five most frequent, `different`: how many there are"""
    return [{**x, 'different': len(x['others']), 'others': sorted(x['others'], key=lambda o: -x['others'][o])[:5]}
            for x in sorted(table.values(), key=lambda x: -x['count'])[:most]]
