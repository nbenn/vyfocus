"""What has happened on a router: keeps the events of some days, and answers the questions of the page and of an LLM"""
from .firewall import Firewall, interface_in
from .model import Names, zones_section
from .rules import PROTOCOLS

HOUR, KEEP = 3600, 7 * 86400
PER_HOUR = 100  # kinds of blocked packets and of alerts with details, the most frequent. `hours` counts all of them
MOST_EVENTS, MOST_DEVICES = 2000, 5000

NUMBERS = {str(n): name for name, n in PROTOCOLS.items()}


def add(log, entries, now):
    """entries: from receive.events. Counts them by hour. What comes a second time is left out: the exporter sends in the
    order of time, and again from where it was if it got no answer"""
    log = log or {}
    out = {'time': int(now), 'devices': log.get('devices'), 'received': dict(log.get('received', {}))}
    tables = {part: {_key(part, e): dict(e) for e in log.get(part, [])} for part in ('hours', 'blocked', 'alerts', 'events')}
    before = log.get('received', {})
    for stream, moment, part, entry in entries:
        time = moment / 1e6
        if moment <= before.get(stream, 0) or not now - KEEP < time < now + HOUR:
            continue
        out['received'][stream] = max(moment, out['received'].get(stream, 0))
        if part != 'events':
            entry = {'hour': int(time) // HOUR * HOUR, **entry, 'protocol': NUMBERS.get(entry['protocol'], entry['protocol'])}
        if part == 'blocked':
            _count(tables['hours'], 'hours', {'hour': entry['hour'], 'interface': entry['in']}, time)
        _count(tables[part], part, entry, time)
    return out | _limited(tables, now)


def notice(log, leases, noticed, now):
    """What no log says: devices without a lease before, and noticed: [(kind, bad, text)] from services.changes"""
    log = log or {'time': int(now), 'received': {}, **{part: [] for part in ('hours', 'blocked', 'alerts', 'events')}}
    known, seen = log.get('devices'), {x['mac']: x for x in leases if x.get('mac')}
    if known is not None:  # the first report only learns which devices there are
        noticed = [*noticed, *(('device', False, f"new device {x.get('name') or 'without a name'} ({mac}) got {x['address']}")
                               for mac, x in seen.items() if mac not in known)]
    table = {_key('events', e): dict(e) for e in log['events']}
    for kind, bad, text in noticed:
        _count(table, 'events', {'kind': kind, 'bad': bad, 'text': text[:200]}, int(now))
    devices = known if known is None and not seen else [*dict.fromkeys([*(known or []), *seen])][-MOST_DEVICES:]
    return {**log, 'devices': devices, **_limited({'events': table}, now)}


def _key(part, entry):
    key = tuple(v for k, v in entry.items() if k not in ('count', 'first', 'last'))
    if part == 'events':
        key += (int(entry['first']) // (1 if entry['kind'] == 'config' else HOUR),)
    return key


def _count(table, part, entry, time):
    entry = {**entry, 'count': 0, 'first': time, 'last': time}
    found = table.setdefault(_key(part, entry), entry)
    found['count'] += 1
    found['first'], found['last'] = min(found['first'], time), max(found['last'], time)


def _limited(tables, now):
    out = {part: [e for e in table.values() if now - KEEP < e['last']] for part, table in tables.items()}
    for part in ('blocked', 'alerts'):
        if part in out:
            out[part] = _top(out[part])
    out['events'] = sorted(out['events'], key=lambda e: e['last'])[-MOST_EVENTS:]
    return out


def _top(blocked):
    kept, per_hour = [], {}
    for b in sorted(blocked, key=lambda b: (b.get('severity', 0), -b['count'])):  # 1 is the most severe
        per_hour[b['hour']] = per_hour.get(b['hour'], 0) + 1
        if per_hour[b['hour']] <= PER_HOUR:
            kept.append(b)
    return kept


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
