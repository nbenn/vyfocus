"""Which traffic passes between two zones, or between interfaces if there are no zones.

Follows what VyOS turns its config into (vyos-1x, data/templates/firewall/
nftables.j2 and nftables-zone.j2). For a new connection:

1. `ipv4 forward filter` (to the router: `input filter`, from it: `output
   filter`). Accepted there means: on to the zones. Only drop is final.
2. The rule set for this pair of zones: `zone B from A firewall name`, else
   `zone B default-firewall name`, else the default action of B. From the router
   it is the default action of the *router's* zone.
3. A packet that leaves the zone's rule set without a verdict (`return`, or
   default-action `return` or `continue`) is accepted.

A rule set without default-action drops, also when another one jumps to it.
Interfaces in no zone: nothing filters what goes out there. Without a local zone,
nothing filters what goes to and from the router.

Without any zone, only step 1 exists and what it accepts is accepted. Interfaces
that no rule tells apart then take the place of a zone, see `split`.
"""
from dataclasses import dataclass, field

from . import packets as p
from .rules import Unclear, interface_names, match, matching_interfaces, one

FAMILIES = ('ipv4', 'ipv6')
NAME = {'ipv4': 'name', 'ipv6': 'ipv6-name'}
NO_ZONE = '(no zone)'
ROUTER = '(router)'


@dataclass
class Zone:
    name: str
    interfaces: list
    local: bool = False   # the router itself
    real: bool = True     # False: not a zone of the config, but interfaces without one, or the router
    problem: str = ''
    label: str = ''       # for a part of a zone, see `split`
    inbound: list = None  # what rules call the interfaces when packets come in: for one in a VRF, the VRF

    def __post_init__(self):
        if self.inbound is None:
            self.inbound = self.interfaces


@dataclass
class Outcome:
    box: p.Box
    verdict: str          # accept, drop, reject or unclear
    ruleset: str          # '' for a zone's default action
    rule: str             # number, or 'default'


@dataclass
class Access:
    """Result for one pair of zones and one address family"""
    source: Zone
    target: Zone
    family: str
    ruleset: str = ''     # name of the zone's rule set, if one applies
    reason: str = ''      # why this rule set or this verdict
    outcomes: list = field(default_factory=list)
    cautions: list = field(default_factory=list)
    reached: set = field(default_factory=set)  # (ruleset, rule number) that some packet gets to match

    def boxes(self, *verdicts):
        return [o.box for o in self.outcomes if o.verdict in verdicts]

    @property
    def allowed(self):
        return self.boxes('accept')

    @property
    def kind(self):
        """all, none, some, except (all but some) or unclear"""
        allowed, denied = self.allowed, self.boxes('drop', 'reject')
        if self.boxes('unclear') or self.source.problem or self.target.problem:
            return 'unclear'
        if p.common([_known(b) for b in allowed], [_known(b) for b in denied if _doubtful(b)]) or \
                p.common([_known(b) for b in allowed if _doubtful(b)], [_known(b) for b in denied]):
            return 'unclear'
        if not allowed:
            return 'none'
        if not denied:
            return 'all'
        by_default = p.union(*(o.box.protocol for o in self.outcomes if o.verdict == 'accept' and o.rule == 'default'))
        return 'except' if sum(b - a + 1 for a, b in by_default) > 128 else 'some'


def _doubtful(box):
    return any(name.startswith('?') for name, _ in box.conditions)


def _known(box):
    return box._replace(conditions=frozenset(c for c in box.conditions if not c[0].startswith('?')))


def answers(boxes):
    """The replies to these packets"""
    return [b._replace(source=b.destination, destination=b.source, source_port=b.destination_port,
                       destination_port=b.source_port, icmp=p.ICMP_TYPES, inbound=b.outbound, outbound=b.inbound,
                       conditions=frozenset()) for b in boxes]


def interface_in(pattern, name):
    return name.startswith(pattern[:-1]) if pattern.endswith('*') else pattern == name


class Firewall:
    def __init__(self, tree):
        """tree: the whole config"""
        self.tree = tree.get('firewall', {})
        self.policy = tree.get('policy', {})
        self.groups = self.tree.get('group', {})
        self.zoned = bool(self.tree.get('zone'))
        self.ports = self._ports(tree)
        self.zones = self._zones(tree)

    # --- zones ---

    def _zones(self, tree):
        zones = []
        for name, node in self.tree.get('zone', {}).items():
            member = node.get('member', {})
            zones.append(Zone(name, [*member.get('interface', {}), *(f'vrf {v}' for v in member.get('vrf', {}))],
                              local='local-zone' in node))
        if not zones:
            return list(split(self)[0].values())
        for a in zones:
            for b in zones:
                if a is not b and any(interface_in(x, y.rstrip('*')) for x in a.interfaces for y in b.interfaces):
                    a.problem = b.problem = f'zones {a.name} and {b.name} share an interface'
        free = [i['name'] for i in interfaces(tree) if i['carries_traffic'] and not any(
            interface_in(m, i['name']) or m == f"vrf {i['vrf']}" for z in zones for m in z.interfaces)]
        if free:
            zones.append(Zone(NO_ZONE, free, real=False))
        if not any(z.local for z in zones):
            zones.append(Zone(ROUTER, [], local=True, real=False))
        return zones

    def _ports(self, tree):
        """{interface: its name for inbound-interface} of all interfaces that packets pass, also those
        that only rules or zones know, such as l2tp*"""
        known = {i['name']: i for i in interfaces(tree)}
        inside = {m for kind in ('bridge', 'bonding') for node in tree.get('interfaces', {}).get(kind, {}).values()
                  for m in node.get('member', {}).get('interface', {})}
        out = {n: i['vrf'] or n for n, i in known.items() if i['carries_traffic']}
        named = [n for _, node in self._mentions() for n in interface_names(node, self.groups)]
        named += [n for z in self.tree.get('zone', {}).values() for n in z.get('member', {}).get('interface', {})]
        for name in named:
            if name in known:
                if not known[name]['off'] and name not in inside and known[name]['type'] not in ('loopback', 'dummy'):
                    out.setdefault(name, known[name]['vrf'] or name)
            elif name != 'lo' and name not in tree.get('vrf', {}).get('name', {}) and \
                    not any(interface_in(name, n) for n in out):
                out[name] = name
        return out

    def _mentions(self):
        """('inbound' or 'outbound', the rule's node) wherever a rule asks for an interface"""
        for family in FAMILIES:
            for chains in self.tree.get(family, {}).values():
                for chain in chains.values():
                    for rule in chain.get('rule', {}).values():
                        if 'disable' not in rule:
                            for field in ('inbound', 'outbound'):
                                if f'{field}-interface' in rule:
                                    yield field, rule[f'{field}-interface']

    def signature(self, name):
        """The same for two interfaces if nothing in the firewall treats them differently"""
        if name not in self.ports:
            return None
        zone = self._zone_of(name) if self.zoned else None
        out = [zone and zone.name]
        for field, node in self._mentions():
            text = self.ports[name] if field == 'inbound' else name
            try:
                out.append(bool(matching_interfaces(node, self.groups, frozenset({text}))))
            except Unclear:
                out.append('unclear')
        for route in (r for kind in ('route', 'route6') for r in self.policy.get(kind, {}).values()):
            out.append(any(interface_in(m, name) for m in route.get('interface', {})))
        return tuple(out)

    def _zone_of(self, name):
        vrf = self.ports[name]
        return next((z for z in self.zones if z.real for m in z.interfaces
                     if interface_in(m, name) or vrf != name and m == f'vrf {vrf}'),
                    Zone(NO_ZONE, [], real=False))

    def part(self, names, label):
        """The zone these interfaces are in, reduced to them"""
        inbound = [self.ports[n] for n in names]
        if not self.zoned:
            return Zone(label, names, real=False, label=label, inbound=inbound)
        zone = self._zone_of(names[0])
        return Zone(zone.name, names, real=zone.real, problem=zone.problem, label=label, inbound=inbound)

    def zone(self, name):
        return next((z for z in self.zones if z.name == name), None)

    def _applies(self, source, target, family):
        """(rule set or None, verdict without one, reason) for a pair of zones"""
        if not self.zoned:
            chain = 'input' if target.local else 'output' if source.local else 'forward'
            return None, 'accept', 'the router talking to itself is never filtered' if source.local and target.local \
                else f'the rules in {family} {chain} filter' if self.tree.get(family, {}).get(chain, {}).get('filter') \
                is not None else f'there is no {family} {chain} filter, so nothing filters this'
        node = self.tree['zone'].get(target.name, {})
        own = self.tree['zone'].get(source.name, {})

        def name(where):
            return one(where, NAME[family])

        def default(zone, where):
            action = one(where, 'default-action', 'drop')
            return None, action, f'no rule set, default action of zone {zone.name}: {action}'

        if source.name == target.name:
            if source.local:
                return None, 'accept', 'the router talking to itself is never filtered'
            inside = node.get('intra-zone-filtering', {})
            if 'action' in inside:
                action = one(inside, 'action')
                return None, action, f'intra-zone-filtering of zone {source.name}: {action}'
            if name(inside.get('firewall', {})):
                return name(inside['firewall']), '', f'intra-zone-filtering of zone {source.name}'
            return None, 'accept', 'traffic within a zone is accepted unless intra-zone-filtering is set'
        if not target.real:
            if not target.local and source.local and source.real:
                return default(source, own)
            what = 'the config has no local zone, so nothing filters traffic to the router' if target.local \
                else 'nothing filters traffic that leaves through an interface without a zone'
            return None, 'accept', what
        if source.local and not source.real:
            return None, 'accept', "the config has no local zone, so nothing filters the router's own traffic"
        pair = node.get('from', {}).get(source.name)
        if pair is not None and name(pair.get('firewall', {})):
            return name(pair['firewall']), '', f'zone {target.name} from {source.name}'
        # For the router's own traffic, VyOS looks at default-firewall only if the target zone has no
        # `from <local zone>` at all, not even for the other address family
        if name(node.get('default-firewall', {})) and not (source.local and pair is not None):
            return name(node['default-firewall']), '', f'default-firewall of zone {target.name}'
        return default(source, own) if source.local else default(target, node)

    # --- evaluation ---

    def access(self, source, target, family, state='new'):
        """What passes from zone to zone. state: 'new' connections, or 'established' to look at replies"""
        result = Access(source, target, family, cautions=self._cautions(source, target, family))
        inbound = frozenset({''} if source.local else source.inbound)
        outbound = frozenset({''} if target.local else target.interfaces)
        boxes = [p.everything(family, inbound, outbound)]
        walk = _Walk(self, result, inbound, outbound, state)

        # 1. The base chain. What it accepts goes on to the zones
        chain = 'input' if target.local else 'output' if source.local else 'forward'
        base = self.tree.get(family, {}).get(chain, {}).get('filter')
        if base is not None and not (source.local and target.local):
            boxes = walk.run(f'{chain} filter', base, boxes, 'accept')
            if self.zoned:
                boxes += [o.box for o in result.outcomes if o.verdict == 'accept']
                result.outcomes = [o for o in result.outcomes if o.verdict != 'accept']

        # 2. The zones
        try:
            name, action, result.reason = self._applies(source, target, family)
        except Unclear as e:
            name, action, result.reason = None, 'unclear', str(e)
        if name:
            result.ruleset = name
            boxes = walk.named(name, boxes)
            action = 'accept'  # 3. left the rule set without a verdict
        result.outcomes += [Outcome(b, action, name or '', 'default') for b in boxes]
        return result

    def replies(self, access):
        """Traffic that may be started but whose replies are dropped"""
        policy = self.tree.get('global-options', {}).get('state-policy', {}).get('established', {}).get('action', {})
        if 'accept' in policy or not access.allowed:
            return []
        back = self.access(access.target, access.source, access.family, 'established').allowed if not policy else []
        sent = answers(access.allowed)
        if access.source.label or access.target.label:  # see `split`; with a VRF the names differ by direction
            sent, back = ([b._replace(inbound=frozenset('*'), outbound=frozenset('*')) for b in x] for x in (sent, back))
        return p.minus(p.joined(sent), p.joined(back))

    def _cautions(self, source, target, family):
        """Things outside the zones that can block traffic as well"""
        out = [z.problem for z in (source, target) if z.problem]
        own = source.local and not target.local
        raw = 'output' if own else 'prerouting'
        if _can_block(self.tree.get(family, {}).get(raw, {}).get('raw', {})):
            out.append(f'the rules in {family} {raw} raw can block this too; they are not evaluated here')
        for name, route in self.policy.get('route6' if family == 'ipv6' else 'route', {}).items():
            here = any(interface_in(m, i) for m in source.interfaces for i in route.get('interface', {}))
            if here and any('drop' in r.get('action', {}) for r in route.get('rule', {}).values()):
                out.append(f'policy route {name} can drop this too; it is not evaluated here')
        if any(_can_block(chain) for hook in self.tree.get('bridge', {}).values() for chain in hook.values()):
            out.append('the bridge firewall can block this too; it is not evaluated here')
        return [] if source.local and target.local else out

    # --- what the report shows ---

    def pairs(self):
        return [(a, b) for a in self.zones for b in self.zones]

    def used(self, family):
        """Names of the rule sets that zones or base chains lead to"""
        rulesets = self.tree.get(family, {}).get('name', {})
        todo = [n for a, b in self.pairs() for n in [self._try_name(a, b, family)] if n]
        for hook in ('forward', 'input', 'output', 'prerouting'):
            for chain in self.tree.get(family, {}).get(hook, {}).values():
                todo += _jumps(chain)
        seen = set()
        while todo:
            name = todo.pop()
            if name not in seen:
                seen.add(name)
                todo += _jumps(rulesets.get(name, {}))
        return seen

    def _try_name(self, a, b, family):
        try:
            return self._applies(a, b, family)[0]
        except Unclear:
            return None


def split(*firewalls):
    """Interfaces in classes that no rule and no zone tells apart, the same classes for all these
    firewalls -> for each firewall {label: Zone}. A class is missing where its interfaces are"""
    classes = {}
    for name in dict.fromkeys(n for f in firewalls for n in f.ports):
        classes.setdefault(tuple(f.signature(name) for f in firewalls), []).append(name)
    out = [{} for _ in firewalls]
    for names in classes.values():
        label = _label(names, firewalls)
        for firewall, zones in zip(firewalls, out):
            if names[0] in firewall.ports:
                zones[label] = firewall.part(names, label)
    for firewall, zones in zip(firewalls, out):
        zones[ROUTER] = next((z for z in firewall.zones if z.local), None) if firewall.zoned else None
        zones[ROUTER] = zones[ROUTER] or Zone(ROUTER, [], local=True, real=False)
    return out


def _label(names, firewalls):
    """An interface group with exactly these interfaces gives the name"""
    if len(names) == 1:
        return names[0]
    for firewall in reversed(firewalls):
        for group in firewall.groups.get('interface-group', {}):
            found = interface_names({'group': {group: {}}}, firewall.groups)
            if {n for n in firewall.ports if any(interface_in(m, n) for m in found)} == set(names):
                return group
    return ', '.join(names) if len(names) <= 3 else f'{names[0]}, {names[1]} and {len(names) - 2} more'


def _jumps(ruleset):
    return [*ruleset.get('default-jump-target', {}),
            *(t for r in ruleset.get('rule', {}).values() for t in r.get('jump-target', {}))]


def _can_block(chain):
    rules = [r for r in chain.get('rule', {}).values() if 'disable' not in r]
    return bool({'drop', 'reject'} & set(chain.get('default-action', {}))) or \
        any(set(r.get('action', {})) - {'accept', 'continue', 'return', 'notrack', 'offload'} for r in rules)


class _Walk:
    """Sends boxes through rule sets and collects the outcomes"""

    def __init__(self, firewall, result, inbound, outbound, state):
        self.firewall, self.result, self.state = firewall, result, state
        self.inbound, self.outbound = inbound, outbound

    def named(self, name, boxes, path=()):
        ruleset = self.firewall.tree.get(self.result.family, {}).get('name', {}).get(name)
        if ruleset is None or name in path:
            self._add(boxes, 'unclear', name, 'default')
            return []
        return self.run(name, ruleset, boxes, 'drop', path + (name,))

    def run(self, name, ruleset, boxes, default, path=()):
        """Returns the boxes that leave the rule set without a verdict"""
        left = []
        for number, rule in sorted_rules(ruleset):
            if 'disable' in rule or not boxes:
                continue
            matched = match(rule, self.firewall.groups, self.result.family, self.inbound, self.outbound, self.state)
            hit = p.common(boxes, [matched]) if matched else []
            if not hit:
                continue
            self.result.reached.add((name, number))
            try:
                action, target = one(rule, 'action'), one(rule, 'jump-target')
            except Unclear:
                action = target = None
            if action in ('continue', 'offload', 'notrack'):
                continue  # offload speeds up a connection, the packet goes on to the next rule
            boxes = p.minus(boxes, [matched])
            if action == 'jump' and target:
                boxes += self.named(target, hit, path)
            elif action == 'return':
                left += hit
            else:
                self._add(hit, action, name, number)
        if boxes:
            self.result.reached.add((name, 'default'))
        try:
            action, target = one(ruleset, 'default-action', default), one(ruleset, 'default-jump-target')
        except Unclear:
            action = target = None
        if action == 'jump' and target:
            return left + self.named(target, boxes, path)
        if action in ('return', 'continue'):
            return left + boxes
        self._add(boxes, action, name, 'default')
        return left

    def _add(self, boxes, action, name, rule):
        # queue: a program decides. synproxy: the router answers first
        verdict = action if action in ('accept', 'drop', 'reject') else 'unclear'
        self.result.outcomes += [Outcome(b, verdict, name, rule) for b in boxes]


def sorted_rules(ruleset):
    return sorted(ruleset.get('rule', {}).items(), key=lambda r: (not r[0].isdigit(), int(r[0]) if r[0].isdigit() else 0))


# --- interfaces ------------------------------------------------------------

def interfaces(tree):
    """All interfaces with their VLANs"""
    out = []

    def add(kind, name, node, path, vlan='', off=False):
        off = off or 'disable' in node
        vrf = next(iter(node.get('vrf', {})), '')
        own_address = bool(node.get('address') or node.get('ipv6', {}).get('address'))
        out.append({'name': name, 'type': kind, 'path': path, 'vlan': vlan, 'node': node, 'vrf': vrf, 'off': off,
                    'carries_traffic': not off and (own_address or kind in ('pppoe', 'openvpn', 'sstpc', 'wwan'))
                    and kind not in ('loopback', 'dummy')})
        for vif in ('vif', 'vif-s', 'vif-c'):
            for number, sub in node.get(vif, {}).items():
                add(kind, f'{name}.{number}', sub, path + (vif, number), number, off)

    for kind, names in tree.get('interfaces', {}).items():
        for name, node in names.items():
            add(kind, name, node, ('interfaces', kind, name))
    return out
