"""May this address open a connection to that one? For the command line and for LLMs"""
import ipaddress

from . import packets as p
from .config import ConfigError
from .firewall import NO_ZONE, Firewall, answers, interface_in, interfaces
from .model import Names, box_text, describe_box, zones_section
from .rules import PROTOCOLS, TRANSLATED, Unclear, match, one

ICMP = {4: ('icmp', 8), 6: ('ipv6-icmp', 128)}  # number of the echo request


def check(tree, source, destination, protocol='tcp', port=None, forwarded=False):
    """-> {verdict: accept, drop, reject, unclear or depends; parts: [...]; from, to, notes}
    forwarded: port forwarding is done, `destination` is the translated address"""
    try:
        source, destination = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    except ValueError as e:
        raise ConfigError(str(e)) from None
    if source.version != destination.version:
        raise ConfigError('one address is IPv4, the other IPv6')
    family = f'ipv{source.version}'
    protocol = protocol.lower()
    if protocol in ('ping', 'icmp', 'icmpv6', 'ipv6-icmp'):
        protocol, icmp = ICMP[source.version]
        port = None
    elif protocol not in PROTOCOLS:
        raise ConfigError(f'unknown protocol {protocol}')
    elif port is not None and (protocol not in ('tcp', 'udp') or not 0 < int(port) < 65536):
        raise ConfigError('a port needs protocol tcp or udp, and is between 1 and 65535')

    firewall, names = Firewall(tree), Names(tree)

    def point(n):
        return ((int(n), int(n)),)

    def packets(inbound, outbound):
        box = p.everything(family, inbound, outbound)._replace(
            protocol=point(PROTOCOLS[protocol]), source=point(source), destination=point(destination))
        if port is not None:
            box = box._replace(destination_port=point(port))
        return box._replace(icmp=point(icmp * 256)) if protocol == ICMP[source.version][0] else box

    a, inbound, note = locate(tree, firewall, source)
    notes, other = [note] if note else [], None
    if not a.local and not forwarded:
        rule, target, other = _forward(tree, firewall, packets((firewall.ports.get(inbound, inbound),), ('',)), family)
        # If the address is the same as before, Linux does not count the connection as translated
        if target and (target[0], target[1] or port) != (str(destination), port):
            address, new_port = target
            found = check(tree, str(source), address, protocol, new_port or port, forwarded=True)
            found['notes'].insert(0, f'port forwarding (destination NAT rule {rule}) sends connections to {destination} on to '
                                     f"{address}{f' port {new_port}' if new_port else ''}, so this is about that address")
            return found
        if other:
            notes.append(f'destination NAT rule {rule} may send this to another address, before the firewall sees it: '
                         'then check with that address')
    b, outbound, note = locate(tree, firewall, destination)
    notes += [note] if note else []
    access = firewall.access(a, b, family)
    wanted = packets(_only(a, inbound, a.inbound), _only(b, outbound, b.interfaces))

    parts = []
    for o in access.outcomes:
        box = p.box_intersect(o.box, wanted)
        if box and not other:
            # Rules can ask whether port forwarding was applied, and that is known here
            box = None if (TRANSLATED, not forwarded) in box.conditions else box._replace(
                conditions=box.conditions - {(TRANSLATED, forwarded)})
        if box:
            unsure = any(name.startswith('?') for name, _ in box.conditions)
            parts.append({'verdict': 'unclear' if unsure else o.verdict,
                          'decided_by': f'rule {o.rule} of {o.ruleset}' if o.rule != 'default' else
                          f'default action of {o.ruleset}' if o.ruleset else access.reason,
                          'packets': box_text(describe_box(box, access, names))})
    verdicts = {x['verdict'] for x in parts}
    notes += access.cautions
    reply = _anywhere(answers([wanted])[0])
    if 'accept' in verdicts and any(p.box_intersect(_anywhere(r), reply) for r in firewall.replies(access)):
        notes.append('the replies are blocked, so the connection does not work')
    return {'verdict': other or (verdicts.pop() if len(verdicts) == 1 else 'depends'), 'parts': parts,
            'from': _side(a, source, inbound, names), 'to': _side(b, destination, outbound, names),
            'protocol': protocol, 'port': port, 'notes': notes}


def _forward(tree, firewall, wanted, family):
    """The first destination NAT rule for these packets -> (number, (address, port or None) if it applies to all of them,
    `depends` or `unclear` if it is not certain that it does). The router uses only the first one"""
    rules = tree.get('nat66' if family == 'ipv6' else 'nat', {}).get('destination', {}).get('rule', {})
    for number, rule in sorted(rules.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 0):
        if 'disable' in rule:
            continue
        conditions = {k: v for k, v in rule.items() if k not in ('translation', 'exclude', 'load-balance')}
        box = match(conditions, firewall.groups, family, wanted.inbound, wanted.outbound)
        if not box or not p.box_intersect(box, wanted):
            continue
        if any(name.startswith('?') for name, _ in box.conditions):
            return number, None, 'unclear'
        if box.conditions or p.minus([wanted], [box]):
            return number, None, 'depends'
        if 'exclude' in rule:
            break
        try:
            to = rule.get('translation', {})
            address, port = str(ipaddress.ip_address(one(to, 'address', ''))), one(to, 'port')
            if 'redirect' in to or 'load-balance' in rule or port and not port.isdigit():
                raise Unclear
            return number, (address, port and int(port)), None
        except (ValueError, Unclear):  # a network, several addresses, the router itself, ...
            return number, None, 'unclear'
    return None, None, None


def _anywhere(box):
    return box._replace(inbound=frozenset('*'), outbound=frozenset('*'))


def _only(zone, interface, everything):
    """The interface as the zone knows it; a pattern or VRF stays whole"""
    if zone.local:
        return ('',)
    return (interface,) if interface in everything else everything


def _side(zone, address, interface, names):
    return {'address': str(address), 'name': names.item(str(address))['name'], 'zone': zone.label or zone.name,
            'interface': interface}


def locate(tree, firewall, address):
    """(zone, interface, note) behind which an address is, by the config alone"""
    networks = []  # (network, interface)
    for i in interfaces(tree):
        for text in i['node'].get('address', {}):
            try:
                own = ipaddress.ip_interface(text)
            except ValueError:
                continue  # dhcp
            if own.ip == address:
                return next(z for z in firewall.zones if z.local), '', ''
            if not i['off']:
                networks.append((own.network, i['name']))
    interface = _longest(networks, address)
    note = ''
    if not interface:
        interface, note = _routed(tree, networks, address)
    if not interface:
        # Usually the default route comes by DHCP or PPPoE
        outside = next((z for z in zones_section(firewall, tree) if z['internet']), None)
        if not outside:
            raise ConfigError(f'the config does not say behind which interface {address} is')
        interface = outside['interfaces'][0]
        note = f'the config has no route to {address}; taken as being on the internet ({interface})'
    return _zone(firewall, interface), interface, note


def _zone(firewall, interface):
    port = firewall.ports.get(interface, interface)
    for z in firewall.zones:
        if any(interface_in(m, interface) or m == f'vrf {port}' for m in z.interfaces):
            return z
    return firewall.zone(NO_ZONE) or _unknown(interface)


def _unknown(interface):
    raise ConfigError(f'{interface} is in no zone and has no address')


def _longest(networks, address):
    hits = [(n.prefixlen, i) for n, i in networks if n.version == address.version and address in n]
    return max(hits, key=lambda x: x[0])[1] if hits else ''


def _routed(tree, networks, address):
    """(interface, note) by the static routes"""
    static = tree.get('protocols', {}).get('static', {})
    best, found = -1, ('', '')
    for net, node in static.get('route6' if address.version == 6 else 'route', {}).items():
        try:
            network = ipaddress.ip_network(net)
        except ValueError:
            continue
        if address not in network or network.prefixlen <= best:
            continue
        hops = [n for n, h in node.get('interface', {}).items() if 'disable' not in h]
        for hop, h in node.get('next-hop', {}).items():
            if 'disable' not in h:
                hops.append(next(iter(h.get('interface', {})), '') or _longest(networks, ipaddress.ip_address(hop)))
        if any(hops):
            best, found = network.prefixlen, (next(filter(None, hops)), f'{address} is behind the static route {net}')
        elif 'blackhole' in node or 'reject' in node:
            best, found = network.prefixlen, ('', '')
    return found


def as_text(result):
    def name(side):
        return f"{side['address']}{' (' + side['name'] + ')' if side['name'] else ''}, {side['zone']}"
    what = result['protocol'] + (f" {result['port']}" if result['port'] else '')
    lines = [f"{result['verdict']}: {name(result['from'])} -> {name(result['to'])}, {what}"]
    for x in result['parts']:
        lines.append(f"  {x['verdict']} by {x['decided_by']}"
                     + (f": {x['packets']}" if len(result['parts']) > 1 or '[' in x['packets'] else ''))
    return '\n'.join(lines + [f'  note: {n}' for n in result['notes']])
