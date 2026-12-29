"""Everything about one device: what it is, what it may reach, what may reach it, and what was blocked"""
import ipaddress
from dataclasses import replace

from . import events, packets as p
from .check import _only, locate
from .config import ConfigError
from .firewall import Firewall
from .model import Names, Reader, describe_box, dhcp_section, groups_section, nat_section, zones_section


def devices(tree, status):
    """Every address that has a name or a DHCP lease, by address"""
    firewall, found = Firewall(tree), {}

    def add(address, **facts):
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            return
        entry = found.setdefault(address, {'address': address, 'name': '', 'mac': '', 'description': '', 'fixed': False,
                                           'until': 0})
        entry.update({k: v for k, v in facts.items() if v and not (k in ('name', 'mac') and entry[k])})
    for network in dhcp_section(Reader(tree)):
        for subnet in network['subnets']:
            for h in subnet['hosts']:
                if not h['disabled']:
                    add(h['address'], name=h['name'], mac=h['mac'], description=h['description'], fixed=True)
    for name, host in tree.get('system', {}).get('static-host-mapping', {}).get('host-name', {}).items():
        for address in host.get('inet', {}):
            add(address, name=name)
    for x in (status or {}).get('leases', []):
        add(x['address'], name=x.get('name'), mac=x.get('mac'), until=x.get('end') or 0)
    for address, entry in found.items():
        entry['zone'], entry['interface'] = _place(tree, firewall, ipaddress.ip_address(address))
    return sorted(found.values(), key=lambda d: (':' in d['address'], int(ipaddress.ip_address(d['address']))))


def _place(tree, firewall, address):
    try:
        zone, interface, _ = locate(tree, firewall, address)
    except ConfigError:
        return '', ''
    return zone.name, interface


def device(tree, address, status, log):
    try:
        address = ipaddress.ip_address(address)
    except ValueError as e:
        raise ConfigError(str(e)) from None
    firewall, names = Firewall(tree), Names(tree)
    zone, interface, note = locate(tree, firewall, address)
    family = f'ipv{address.version}'
    number = ((int(address), int(address)),)
    here = next((d for d in devices(tree, status) if d['address'] == str(address)), {
        'address': str(address), 'name': names.item(str(address))['name'], 'mac': '', 'description': '', 'fixed': False,
        'until': 0, 'zone': zone.name, 'interface': interface})

    def side(other, outgoing):
        a, b = (zone, other) if outgoing else (other, zone)
        access = firewall.access(a, b, family)
        own = 'source' if outgoing else 'destination'
        inside = p.everything(family, _only(a, interface if outgoing else '', a.inbound),
                              _only(b, '' if outgoing else interface, b.interfaces))._replace(**{own: number})
        outcomes = [replace(o, box=box) for o in access.outcomes for box in [p.box_intersect(o.box, inside)] if box]
        access = replace(access, outcomes=outcomes)
        kind = access.kind

        def texts(boxes):
            # The device itself goes without saying
            return [describe_box(b._replace(**{own: p.addresses(family)}), access, names) for b in p.simplify(boxes, family)]
        return {'zone': other.name, 'kind': kind, 'allowed': texts(access.allowed) if kind != 'all' else [],
                'blocked': texts(access.boxes('drop', 'reject')) if kind == 'except' else [],
                'ruleset': access.ruleset, 'reason': access.reason}
    order = [z['name'] for z in zones_section(firewall, tree)]
    others = sorted(firewall.zones, key=lambda z: order.index(z.name))
    seen = [b for b in (log or {}).get('blocked', []) if str(address) in (b['source'], b['target'])]
    alerts = [a for a in (log or {}).get('alerts', []) if str(address) in (a['source'], a['target'])]
    return {**here, 'note': note, 'family': family,
            'reaches': [side(z, True) for z in others], 'reached_by': [side(z, False) for z in others],
            'groups': [g['name'] for g in groups_section(firewall, names) if _member(g, address)],
            'forwards': [r for r in nat_section(Reader(tree), firewall.groups, names)
                         if r['direction'] == 'destination' and not r['disabled'] and r['address']
                         and r['address']['text'] == str(address)],
            'alerts': events.alerts_of(alerts, tree, (status or {}).get('leases', [])),
            'blocked': events.packets_of(seen, tree, (status or {}).get('leases', []))}


def _member(group, address):
    if not group['kind'].endswith(('address-group', 'network-group')):
        return False
    for item in group['members']:
        try:
            (first, last), = p.parse_address(item['text'])
            if (':' in item['text']) == (address.version == 6) and first <= int(address) <= last:
                return True
        except ValueError:
            continue
    return False
