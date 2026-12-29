"""Config tree -> everything the report and the web page show, as plain data (JSON)"""
import ipaddress

from . import __version__
from . import packets as p
from .config import set_lines
from .firewall import FAMILIES, NO_ZONE, Firewall, _known, interfaces, sorted_rules
from .rules import PROTOCOL_NAMES, Unclear, group_kind, match, members, negated
from .tables import tables


class Reader:
    """Part of the config tree that remembers what has been looked at.
    Whatever nobody asked for ends up in the list of settings that aren't shown elsewhere."""

    def __init__(self, tree, path=(), seen=None):
        self.tree, self.path = tree, path
        self.seen = set() if seen is None else seen

    def at(self, *path):
        node = self.tree
        for name in path:
            node = node.get(name, {})
        return Reader(node, self.path + path, self.seen)

    def all(self, *path):
        """The values of a setting"""
        self.seen.add(self.path + path)
        return list(self.at(*path).tree)

    def one(self, *path):
        return ', '.join(self.all(*path))

    def flag(self, *path):
        self.seen.add(self.path + path)
        return path[-1] in self.at(*path[:-1]).tree

    def items(self, *path):
        """[(name, Reader)] of a list like `peer <name> ...`"""
        node = self.at(*path)
        for name in node.tree:
            if not node.tree[name]:
                self.seen.add(node.path + (name,))
        return [(name, node.at(name)) for name in node.tree]

    def done(self, *path):
        """Everything below is shown"""
        self.seen.add(self.path + path)

    def rest(self):
        """Tree of what has not been looked at"""
        def walk(tree, path):
            if path in self.seen:
                return None
            if not tree:
                return {}
            left = {k: sub for k, v in tree.items() if (sub := walk(v, path + (k,))) is not None}
            return left or None
        return walk(self.tree, self.path) or {}


class Names:
    """Names for addresses: from DHCP static mappings, static host mappings and the router's interfaces"""

    def __init__(self, tree):
        self.hosts, self.networks = {}, {}
        firewall = Firewall(tree)
        for i in interfaces(tree):
            zone = next((z.name for z in firewall.zones if z.real and i['name'] in z.interfaces), '')
            label = zone or next(iter(i['node'].get('description', {})), '') or i['name']
            for address in i['node'].get('address', {}):
                try:
                    ip = ipaddress.ip_interface(address)
                except ValueError:
                    continue  # dhcp
                self.hosts[str(ip.ip)] = f'router ({label})'
                if ip.network.num_addresses > 1:
                    self.networks[str(ip.network)] = label
        for server in ('dhcp-server', 'dhcpv6-server'):
            for network in tree.get('service', {}).get(server, {}).get('shared-network-name', {}).values():
                for subnet in network.get('subnet', {}).values():
                    for name, host in subnet.get('static-mapping', {}).items():
                        for key in ('ip-address', 'ipv6-address'):
                            self.hosts.update({a: name for a in host.get(key, {})})
        for name, host in tree.get('system', {}).get('static-host-mapping', {}).get('host-name', {}).items():
            self.hosts.update({a: name for a in host.get('inet', {})})

    def item(self, text):
        bare = text.removesuffix('/32').removesuffix('/128')
        return {'text': bare, 'name': self.hosts.get(bare) or self.networks.get(text, '')}

    def items(self, texts):
        return [self.item(t) for t in texts]


# --- boxes as text ---------------------------------------------------------

def describe_numbers(numbers, everything, show):
    """(not, texts): no texts for everything, "all but ..." if that covers more than half"""
    if numbers == everything:
        return False, []
    if sum(b - a + 1 for a, b in numbers) * 2 > everything[0][1]:
        return True, show(p.subtract(everything, numbers))
    return False, show(numbers)


def describe_service(box, family):
    def names(numbers):
        out = []
        for a, b in numbers:
            out += [PROTOCOL_NAMES.get(n, f'protocol {n}') for n in range(a, b + 1)] if b - a < 5 \
                else [f'protocols {a}-{b}']
        return out
    no, protocols = describe_numbers(box.protocol, p.PROTOCOLS, names)
    text = ('all but ' if no else '') + (', ' if no else '/').join(protocols) if protocols else 'any protocol'
    for side in ('source_port', 'destination_port'):
        no, ports = describe_numbers(getattr(box, side), p.PORTS, lambda n: p.show_numbers(n).split(', '))
        if ports:
            text += (' from port' if side == 'source_port' else '') + (' all but ' if no else ' ') + ', '.join(ports)
    if box.icmp != p.ICMP_TYPES:
        text += ' type ' + ', '.join(str(t) for t in sorted({n // 256 for a, b in box.icmp for n in (a, b)}))
    return text


def describe_box(box, access, names):
    """A set of allowed packets in words"""
    def addresses(numbers):
        no, texts = describe_numbers(numbers, p.addresses(access.family),
                                     lambda n: p.show_addresses(n, access.family))
        return {'not': no, 'items': names.items(texts)}
    conditions = [name if yes else f'not: {name}' for name, yes in sorted(box.conditions) if name[0] != '?']
    for field, zone, text in (('inbound', access.source, 'in through'), ('outbound', access.target, 'out through')):
        used = getattr(box, field)
        if zone.interfaces and used < set(zone.interfaces):
            conditions.append(f"{text} {', '.join(sorted(used))}")
    return {'source': addresses(box.source), 'destination': addresses(box.destination),
            'service': describe_service(box, access.family), 'conditions': conditions,
            'unclear': sorted({name[1:] for name, _ in box.conditions if name[0] == '?'})}


def box_text(described):
    """One line: 'tcp 445, from any, to 192.0.2.5 (nas)'"""
    def side(s):
        items = [f"{i['text']} ({i['name']})" if i['name'] else i['text'] for i in s['items']]
        if not items:
            return 'any'
        more = f' and {len(items) - 8} more' if len(items) > 8 else ''
        return ('all but ' if s['not'] else '') + ', '.join(items[:8]) + more
    text = f"{described['service']}, from {side(described['source'])}, to {side(described['destination'])}"
    if described['conditions']:
        text += f" [if {'; '.join(described['conditions'])}]"
    if described['unclear']:
        text += f" [unclear: {'; '.join(described['unclear'])}]"
    return text


# --- rules as written ------------------------------------------------------

GROUP_KEYS = {'address-group': 'address', 'network-group': 'network', 'port-group': 'port', 'domain-group': 'address',
              'mac-group': 'mac-address', 'remote-group': 'url', 'interface-group': 'interface',
              'ipv6-address-group': 'address', 'ipv6-network-group': 'network'}


def describe_side(side, groups, family, names):
    """`source`/`destination` of a rule -> (addresses, ports, other matches)"""
    addresses, ports, other = [], [], []

    def entry(text, group='', found=None):
        no, text = negated(text)
        return {'not': no, 'group': group and text, 'items': found if found is not None else [names.item(text)]}
    for key, value in side.items():
        if key in ('address', 'fqdn'):
            addresses += [entry(v) for v in value]
        elif key == 'port':
            ports += [entry(v, found=[{'text': x, 'name': ''} for x in v.split(',')]) | {'not': False} for v in value]
        elif key == 'group':
            for kind, refs in value.items():
                for ref in refs:
                    try:
                        found = members(groups, group_kind(kind, family), negated(ref)[1], GROUP_KEYS.get(kind, ''))
                    except Unclear:
                        found = []
                    (ports if kind == 'port-group' else addresses).append(entry(ref, kind, names.items(found)))
        else:
            other += set_lines({key: value})
    return addresses, ports, other


def describe_rule(number, rule, groups, family, names):
    source, source_ports, other = describe_side(rule.get('source', {}), groups, family, names)
    target, ports, more = describe_side(rule.get('destination', {}), groups, family, names)
    conditions = [f'source {x}' for x in other] + [f'destination {x}' for x in more]
    if source_ports:
        conditions.append('source port ' + ', '.join(
            ('not ' if s['not'] else '') + ', '.join(i['text'] for i in s['items']) for s in source_ports))
    known = {'action', 'description', 'log', 'log-options', 'source', 'destination', 'protocol', 'disable', 'state',
             'jump-target', 'last-used'}
    conditions += [line for key, node in rule.items() if key not in known for line in set_lines({key: node})]
    # Independent of zones: only to learn what isn't understood
    box = match({k: v for k, v in rule.items() if k != 'state'}, groups, family, {''}, {''})
    return {'number': number, 'action': ', '.join(rule.get('action', {})) or 'missing',
            'jump': ', '.join(rule.get('jump-target', {})), 'description': ', '.join(rule.get('description', {})),
            'disabled': 'disable' in rule, 'log': 'log' in rule, 'states': sorted(rule.get('state', {})),
            'protocol': ', '.join(rule.get('protocol', {})), 'source': source, 'destination': target, 'ports': ports,
            'conditions': conditions,
            'unclear': sorted(n[1:] for n, _ in box.conditions if n[0] == '?') if box else []}


# --- sections --------------------------------------------------------------

def access_table(firewall, names, family):
    tree = firewall.tree.get(family, {})
    rulesets = {}
    chains = [(n, r, 'drop') for n, r in tree.get('name', {}).items()] + \
             [(f'{h} filter', tree[h]['filter'], 'accept') for h in ('forward', 'input', 'output')
              if 'filter' in tree.get(h, {})]
    used = firewall.used(family)
    for name, ruleset, default in chains:
        rulesets[name] = {
            'name': name, 'description': ', '.join(ruleset.get('description', {})),
            'default': ', '.join(ruleset.get('default-action', {})) or default,
            'default_given': 'default-action' in ruleset, 'default_log': 'default-log' in ruleset,
            'default_jump': ', '.join(ruleset.get('default-jump-target', {})),
            'used': name in used or name not in tree.get('name', {}),
            'rules': [describe_rule(n, r, firewall.groups, family, names) for n, r in sorted_rules(ruleset)]}
    cells = []
    for a, b in firewall.pairs():
        access = firewall.access(a, b, family)
        reached = {}
        for name, number in sorted(access.reached):
            reached.setdefault(name, []).append(number)
        unclear = {n[1:] for o in access.outcomes for n, _ in o.box.conditions if n[0] == '?'}
        unclear |= {f'rule set {o.ruleset}, {"default action" if o.rule == "default" else "rule " + o.rule}: '
                    'this action is not interpreted' for o in access.outcomes if o.verdict == 'unclear'}
        cells.append({
            'from': a.name, 'to': b.name, 'kind': access.kind, 'ruleset': access.ruleset, 'reason': access.reason,
            'reached': reached, 'unclear': sorted(unclear), 'cautions': access.cautions,
            'denied_with': sorted({o.verdict for o in access.outcomes if o.verdict in ('drop', 'reject')}),
            'allowed': [describe_box(x, access, names) for x in p.simplify(access.allowed, family)]
            if access.kind != 'all' else [],
            'blocked': [describe_box(x, access, names) for x in p.simplify(access.boxes('drop', 'reject'), family)]
            if access.kind == 'except' else [],
            'replies_blocked': [box_text(describe_box(x, firewall.access(b, a, family), names))
                                for x in p.simplify([_known(x) for x in firewall.replies(access)], family)][:5]})
    return {'rulesets': rulesets, 'cells': cells}


def groups_section(firewall, names):
    out = []
    for kind, node in firewall.groups.items():
        if kind == 'dynamic-group':
            out += [{'kind': k, 'name': n, 'description': ', '.join(g.get('description', {})), 'members': [],
                     'includes': [], 'note': 'filled while the router runs'} for k, v in node.items() for n, g in v.items()]
            continue
        for name, group in node.items():
            try:
                found = members(firewall.groups, kind, name, GROUP_KEYS.get(kind, ''))
                note = '' if found else 'empty: matches nothing'
            except Unclear as e:
                found, note = [], str(e)
            out.append({'kind': kind, 'name': name, 'description': ', '.join(group.get('description', {})),
                        'members': names.items(found), 'includes': list(group.get('include', {})), 'note': note})
    return out


def networks_section(reader, firewall, dhcp):
    out = []
    for i in interfaces(reader.tree):
        node = reader.at(*i['path'])
        addresses = node.all('address')
        served = [s for n in dhcp for s in n['subnets'] if any(_inside(a, s['subnet']) for a in addresses)]
        out.append({
            'interface': i['name'], 'type': i['type'], 'vlan': i['vlan'], 'description': node.one('description'),
            'zone': next((z.name for z in firewall.zones if z.real and (i['name'] in z.interfaces or any(
                m.endswith('*') and i['name'].startswith(m[:-1]) or m == f"vrf {i['vrf']}" for m in z.interfaces))), ''),
            'addresses': addresses, 'mac': node.one('mac'), 'vrf': node.one('vrf'), 'disabled': i['off'],
            'filtered': i['carries_traffic'],
            'dhcp': [r for s in served for r in s['ranges']],
            'dns': [d for s in served for d in s['dns']]})
        node.flag('disable')
    return out


def _inside(address, subnet):
    try:
        return ipaddress.ip_interface(address).ip in ipaddress.ip_network(subnet)
    except ValueError:
        return False


def dhcp_section(reader):
    out = []
    for version, server in ((4, 'dhcp-server'), (6, 'dhcpv6-server')):
        for name, network in reader.items('service', server, 'shared-network-name'):
            subnets = []
            for subnet, node in network.items('subnet'):
                option = node.at('option')
                shared = network.at('option')
                hosts = [{'name': host, 'address': m.one('ip-address') or m.one('ipv6-address'),
                          'mac': m.one('mac') or m.one('duid'), 'description': m.one('description'),
                          'disabled': m.flag('disable')} for host, m in node.items('static-mapping')]
                subnets.append({
                    'subnet': subnet, 'ranges': [f"{r.one('start')} - {r.one('stop')}" for _, r in node.items('range')],
                    'router': option.one('default-router') or shared.one('default-router'),
                    'dns': option.all('name-server') or shared.all('name-server'),
                    'domain': option.one('domain-name') or shared.one('domain-name'), 'lease': node.one('lease'),
                    'hosts': hosts, 'disabled': node.flag('disable')})
                node.done('subnet-id')
            out.append({'name': name, 'version': version, 'description': network.one('description'),
                        'disabled': network.flag('disable'), 'authoritative': network.flag('authoritative'),
                        'subnets': subnets})
    return out


def nat_section(reader, groups, names):
    out = []
    for direction, interface in (('destination', 'inbound-interface'), ('source', 'outbound-interface'),
                                 ('static', 'inbound-interface')):
        for number, node in sorted(reader.items('nat', direction, 'rule'), key=lambda x: int(x[0]) if x[0].isdigit() else 0):
            source, source_ports, other = describe_side(node.at('source').tree, groups, 'ipv4', names)
            target, ports, more = describe_side(node.at('destination').tree, groups, 'ipv4', names)
            translation = node.at('translation')
            address = translation.one('address')
            redirect = translation.one('redirect', 'port')
            node.done('source')
            node.done('destination')
            out.append({
                'direction': direction, 'number': number, 'description': node.one('description'),
                'disabled': node.flag('disable'), 'exclude': node.flag('exclude'), 'protocol': node.one('protocol'),
                # static rules have the name directly below, the others below `name` or `group`
                'interface': node.one(interface, 'name') or node.one(interface, 'group') or node.one(interface),
                'source': source, 'source_ports': source_ports, 'destination': target, 'ports': ports,
                'conditions': other + more,
                'address': names.item(address) if address else None if not redirect else {'text': 'the router', 'name': ''},
                'port': translation.one('port') or redirect})
    return out


def dns_section(reader, names):
    forwarding = reader.at('service', 'dns', 'forwarding')
    return {
        'forwarding': {
            'listen': names.items(forwarding.all('listen-address')), 'allow': names.items(forwarding.all('allow-from')),
            'servers': [n for n, _ in forwarding.items('name-server')], 'system': forwarding.flag('system'),
            'dhcp': forwarding.all('dhcp'), 'dnssec': forwarding.one('dnssec'),
            'domains': [{'name': d, 'servers': names.items([s for s, _ in node.items('name-server')])}
                        for d, node in forwarding.items('domain')]} if forwarding.tree else None,
        'dynamic': [{'name': n, 'hosts': node.all('host-name'), 'service': node.one('server') or node.one('protocol'),
                     'interface': node.one('address', 'interface')}
                    for n, node in reader.items('service', 'dns', 'dynamic', 'name')],
        'hosts': [{'name': n, 'addresses': node.all('inet'), 'aliases': node.all('alias')}
                  for n, node in reader.items('system', 'static-host-mapping', 'host-name')],
        'router': reader.all('system', 'name-server')}


def ntp_section(reader, names):
    ntp = reader.at('service', 'ntp')
    servers = [{'name': n, 'options': set_lines(node.tree)} for n, node in ntp.items('server')]
    ntp.done('server')
    return {'servers': servers, 'allow': names.items(ntp.all('allow-client', 'address')), 'listen': ntp.all('listen-address')}


def wireguard_section(reader):
    for _, node in reader.items('interfaces', 'wireguard'):
        node.done('private-key')
    return [{'name': name, 'description': node.one('description'), 'addresses': node.all('address'),
             'port': node.one('port'),
             'peers': [{'name': peer, 'description': q.one('description'), 'allowed': q.all('allowed-ips'),
                        'endpoint': ':'.join(x for x in (q.one('address') or q.one('host-name'), q.one('port')) if x),
                        'keepalive': q.one('persistent-keepalive'), 'public_key': q.one('public-key'),
                        'preshared_key': q.flag('preshared-key'), 'disabled': q.flag('disable')}
                       for peer, q in node.items('peer')]}
            for name, node in reader.items('interfaces', 'wireguard')]


def routing_section(reader, names):
    static = []
    for key in ('route', 'route6'):
        for net, node in reader.items('protocols', 'static', key):
            via = [names.item(hop) | {'distance': h.one('distance'), 'disabled': h.flag('disable')}
                   for hop, h in node.items('next-hop')]
            via += [{'text': i, 'name': '', 'distance': h.one('distance'), 'disabled': h.flag('disable')}
                    for i, h in node.items('interface')]
            via += [{'text': k, 'name': 'dropped', 'distance': node.one(k, 'distance'), 'disabled': False}
                    for k in ('blackhole', 'reject') if node.flag(k)]
            static.append({'network': net, 'description': node.one('description'), 'via': via})
    bgp = reader.at('protocols', 'bgp')
    return {'static': static, 'bgp': {
        'as': bgp.one('system-as'), 'router_id': bgp.one('parameters', 'router-id'),
        'neighbors': [{'address': a, 'as': n.one('remote-as'), 'description': n.one('description'),
                       'peer_group': n.one('peer-group'), 'disabled': n.flag('shutdown'),
                       'families': [f for f, _ in n.items('address-family')]}
                      for a, n in bgp.items('neighbor')]} if bgp.tree else None}


def firewall_rest(reader, firewall):
    """Marks what the access table covers"""
    fw = reader.at('firewall')
    for state in ('established', 'related', 'invalid'):
        fw.done('global-options', 'state-policy', state)
    fw.done('group')
    for family in FAMILIES:
        fw.done(family, 'name')
        for chain in ('forward', 'input', 'output'):
            fw.done(family, chain, 'filter')
    for zone, node in fw.items('zone'):
        for key in ('member', 'default-action', 'default-firewall', 'intra-zone-filtering', 'local-zone', 'from',
                    'description', 'default-log'):
            node.done(key)


def zones_section(firewall, tree):
    """In the order of the config, but the internet, the router and interfaces without a zone last.
    Without zones: the interfaces, see firewall.split"""
    outside = {i for r in tree.get('nat', {}).get('source', {}).get('rule', {}).values()
               if 'masquerade' in r.get('translation', {}).get('address', {})
               for i in r.get('outbound-interface', {}).get('name', {})}
    out = []
    for z in firewall.zones:
        node = firewall.tree.get('zone', {}).get(z.name, {}) if z.real else {}
        described = ', '.join(node.get('description', {}))
        if not z.real and len(z.interfaces) == 1:
            described = next((', '.join(i['node'].get('description', {})) for i in interfaces(tree)
                              if i['name'] == z.interfaces[0]), '')
        elif z.label and not z.name.startswith(z.interfaces[0] + ', '):  # named after an interface group
            described = ', '.join(z.interfaces)
        inside = outside & set(z.interfaces)
        out.append({'name': z.name, 'interfaces': z.interfaces, 'local': z.local, 'real': z.real,
                    'internet': z.name != NO_ZONE and bool(inside) and (z.real or len(inside) == len(z.interfaces)),
                    'description': described,
                    'default': ', '.join(node.get('default-action', {})) or ('drop' if z.real else ''),
                    'default_log': 'default-log' in node})
    return sorted(out, key=lambda z: (z['local'] or z['name'] == NO_ZONE, not z['local'], z['internet']))


def unused_groups(lines, groups):
    """Names of groups that nothing mentions. One of another kind with the same name counts as a mention"""
    mentioned = set()
    for line in lines:
        *path, name = line.replace("'", '').split()
        own = path[:2] == ['firewall', 'group'] and path[-1] != 'include'
        if path and not own and (path[-1].endswith('group') or path[-1] == 'include'):
            mentioned.add(name.lstrip('!'))
    return [g['name'] for g in groups if g['name'] not in mentioned]


def lost_forwards(tree, nat, zones):
    """Port forwarding from the internet that the firewall then blocks: [{number, target, decided_by}]"""
    from .check import check  # it needs this module
    outside = {i for z in zones if z['internet'] for i in z['interfaces']}
    out = []
    for rule in nat:
        port = rule['port'] or next((i['text'] for e in rule['ports'] for i in e['items']), '')
        if (rule['direction'] != 'destination' or rule['disabled'] or rule['exclude'] or rule['source'] or not port.isdigit()
                or rule['interface'] not in outside or not rule['address']):
            continue
        try:  # some address on the internet that no config has
            found = check(tree, '192.88.99.1', rule['address']['text'], rule['protocol'].split('_')[0], int(port), forwarded=True)
        except ConfigError:
            continue
        if found['verdict'] in ('drop', 'reject'):
            out.append({'number': rule['number'], 'target': f"{rule['address']['name'] or rule['address']['text']} port {port}",
                        'decided_by': found['parts'][0]['decided_by']})
    return out


def build(tree):
    reader, firewall, names = Reader(tree), Firewall(tree), Names(tree)
    policy = firewall.tree.get('global-options', {}).get('state-policy', {})
    dhcp = dhcp_section(reader)
    out = {
        'vyfocus': __version__,
        'host': reader.one('system', 'host-name') or 'router', 'domain': reader.one('system', 'domain-name'),
        'timezone': reader.one('system', 'time-zone'),
        'zones': zones_section(firewall, tree),
        'state_policy': {s: ', '.join(policy.get(s, {}).get('action', {})) for s in ('established', 'related', 'invalid')},
        'access': {f: access_table(firewall, names, f) for f in FAMILIES},
        'groups': groups_section(firewall, names),
        'networks': networks_section(reader, firewall, dhcp),
        'dhcp': dhcp, 'nat': nat_section(reader, firewall.groups, names), 'dns': dns_section(reader, names),
        'ntp': ntp_section(reader, names), 'wireguard': wireguard_section(reader),
        'routing': routing_section(reader, names)}
    firewall_rest(reader, firewall)
    out['tables'] = tables(reader)
    out['lines'] = set_lines(tree)
    out['unused_groups'] = unused_groups(out['lines'], out['groups'])
    out['lost_forwards'] = lost_forwards(tree, out['nat'], out['zones'])
    out['rest'] = [{'section': section, 'lines': set_lines({section: node})} for section, node in reader.rest().items()]
    return out
