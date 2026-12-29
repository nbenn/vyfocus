"""One firewall rule -> the box of packets it matches.

Follows `parse_rule` in vyos-1x (python/vyos/firewall.py). All parts of a rule
have to match, so one box is enough. A part that depends on something outside the
config becomes a condition; a part this program doesn't understand becomes a
condition that starts with "?" and makes the result unclear.
"""
from . import packets as p
from .config import set_lines

PROTOCOLS = {
    'icmp': 1, 'igmp': 2, 'ggp': 3, 'ipencap': 4, 'st': 5, 'tcp': 6, 'egp': 8, 'igp': 9, 'pup': 12, 'udp': 17,
    'hmp': 20, 'xns-idp': 22, 'rdp': 27, 'iso-tp4': 29, 'dccp': 33, 'xtp': 36, 'ddp': 37, 'idpr-cmtp': 38, 'ipv6': 41,
    'ipv6-route': 43, 'ipv6-frag': 44, 'idrp': 45, 'rsvp': 46, 'gre': 47, 'esp': 50, 'ah': 51, 'skip': 57,
    'ipv6-icmp': 58, 'ipv6-nonxt': 59, 'ipv6-opts': 60, 'rspf': 73, 'vmtp': 81, 'eigrp': 88, 'ospf': 89,
    'ax.25': 93, 'ipip': 94, 'etherip': 97, 'encap': 98, 'pim': 103, 'ipcomp': 108, 'vrrp': 112, 'l2tp': 115,
    'isis': 124, 'sctp': 132, 'fc': 133, 'mobility-header': 135, 'udplite': 136, 'mpls-in-ip': 137, 'manet': 138,
    'hip': 139, 'shim6': 140, 'wesp': 141, 'rohc': 142}
PROTOCOL_NAMES = {n: name for name, n in PROTOCOLS.items()}

PORTS = {
    'ftp-data': 20, 'ftp': 21, 'ssh': 22, 'telnet': 23, 'smtp': 25, 'domain': 53, 'bootps': 67, 'bootpc': 68,
    'tftp': 69, 'http': 80, 'kerberos': 88, 'pop3': 110, 'sunrpc': 111, 'ntp': 123, 'netbios-ns': 137,
    'netbios-dgm': 138, 'netbios-ssn': 139, 'imap2': 143, 'snmp': 161, 'snmp-trap': 162, 'bgp': 179, 'ldap': 389,
    'https': 443, 'microsoft-ds': 445, 'submissions': 465, 'isakmp': 500, 'syslog': 514, 'submission': 587,
    'ldaps': 636, 'domain-s': 853, 'imaps': 993, 'pop3s': 995, 'openvpn': 1194, 'mysql': 3306, 'ipsec-nat-t': 4500,
    'sip': 5060, 'sip-tls': 5061, 'mdns': 5353, 'postgresql': 5432}

ICMP = {
    'echo-reply': 0, 'destination-unreachable': 3, 'source-quench': 4, 'redirect': 5, 'echo-request': 8,
    'router-advertisement': 9, 'router-solicitation': 10, 'time-exceeded': 11, 'parameter-problem': 12,
    'timestamp-request': 13, 'timestamp-reply': 14, 'info-request': 15, 'info-reply': 16,
    'address-mask-request': 17, 'address-mask-reply': 18}
ICMP6 = {
    'destination-unreachable': 1, 'packet-too-big': 2, 'time-exceeded': 3, 'parameter-problem': 4,
    'echo-request': 128, 'echo-reply': 129, 'mld-listener-query': 130, 'mld-listener-report': 131,
    'mld-listener-reduction': 132, 'nd-router-solicit': 133, 'nd-router-advert': 134, 'nd-neighbor-solicit': 135,
    'nd-neighbor-advert': 136, 'nd-redirect': 137, 'router-renumbering': 138, 'ind-neighbor-solicit': 141,
    'ind-neighbor-advert': 142, 'mld2-listener-report': 143}

# Have no influence on whether the rule matches
NO_MATCH = {'action', 'description', 'log', 'log-options', 'jump-target', 'offload-target', 'last-used', 'disable',
            'set', 'add-address-to-group', 'queue', 'queue-options', 'synproxy'}
# Can't be decided from the config: shown as they are
CONDITIONS = {'conntrack-helper', 'connection-mark', 'dscp', 'dscp-exclude', 'fib', 'fragment', 'gre', 'hop-limit',
              'ipsec', 'limit', 'mark', 'packet-length', 'packet-length-exclude', 'packet-type', 'recent', 'tcp',
              'time', 'ttl'}


TRANSLATED = 'destination was translated by NAT'


class Unclear(Exception):
    """Something this program can't interpret"""


def one(node, key, default=None):
    """The value of a setting that can have only one"""
    values = list(node.get(key, {}))
    if len(values) > 1:
        raise Unclear(f'{key} is set more than once')
    return values[0] if values else default


def negated(text):
    return (True, text[1:]) if text.startswith('!') else (False, text)


# --- groups ----------------------------------------------------------------

def members(groups, kind, name, key, seen=()):
    """Members of a group, with those of the groups it includes"""
    group = groups.get(kind, {}).get(name)
    if group is None or name in seen:
        raise Unclear(f'{kind} {name} does not exist' if group is None else f'{kind} {name} includes itself')
    out = list(group.get(key, {}))
    for other in group.get('include', {}):
        out += [m for m in members(groups, kind, other, key, seen + (name,)) if m not in out]
    return out


def group_kind(kind, family):
    """Rules say address-group for both families, the groups have different names"""
    return f'ipv6-{kind}' if family == 'ipv6' and kind in ('address-group', 'network-group') else kind


# --- parts of a rule -------------------------------------------------------

def _address(text, family):
    try:
        numbers = p.parse_address(text)
    except ValueError:
        raise Unclear(f'address {text}') from None
    if (':' in text) != (family == 'ipv6'):
        raise Unclear(f'address {text} in a rule for {family}')
    return numbers


def _port(text):
    first, _, last = text.partition('-')
    numbers = [PORTS.get(x) or (int(x) if x.isdigit() else None) for x in (first, last or first)]
    if None in numbers or not 0 <= numbers[0] <= numbers[1] <= 65535:
        raise Unclear(f'port {text}')
    return tuple(numbers)


def _without(everything, numbers, no):
    return p.subtract(everything, numbers) if no else numbers


def _protocol(text):
    no, name = negated(text)
    if name == 'all' and not no:
        return p.PROTOCOLS
    if name == 'tcp_udp':
        numbers = ((p.TCP, p.TCP), (p.UDP, p.UDP))
    else:
        n = int(name) if name.isdigit() else PROTOCOLS.get(name)
        if n is None or n > 255:
            raise Unclear(f'protocol {text}')
        numbers = ((n, n),)
    return _without(p.PROTOCOLS, numbers, no)


def _ports(text):
    """'22,80-90,!443'. Like VyOS: positive and negated ones are two matches"""
    yes = [_port(x) for x in text.split(',') if not x.startswith('!')]
    no = [_port(x[1:]) for x in text.split(',') if x.startswith('!')]
    return p.subtract(p.union(yes) if yes else p.PORTS, p.union(no))


def _icmp(node, family):
    types = ICMP6 if family == 'ipv6' else ICMP
    if 'type-name' in node:  # VyOS then ignores type and code
        name = one(node, 'type-name')
        if name not in types:
            raise Unclear(f'icmp type {name}')
        return ((types[name] * 256, types[name] * 256 + 255),)
    if set(node) - {'type', 'code'}:
        raise Unclear('icmp ' + ' '.join(node))
    try:
        kind, code = (None if v is None else int(v) for v in (one(node, 'type'), one(node, 'code')))
    except ValueError:
        raise Unclear('icmp type') from None
    return p.union([(t * 256 + (code or 0), t * 256 + (255 if code is None else code))
                    for t in (range(256) if kind is None else [kind])])


def _interface_matches(pattern, name):
    """Does `pattern` from a rule match the zone's member `name`?"""
    if name == '':
        return False
    if name.startswith('vrf '):
        raise Unclear(f'interface {pattern} in a zone made of VRFs')
    if pattern.endswith('*') and name.rstrip('*').startswith(pattern[:-1]):
        return True
    if name.endswith('*') and pattern != name and pattern.rstrip('*').startswith(name[:-1]):
        raise Unclear(f'interface {pattern} is only a part of {name}')
    return pattern == name


def interface_names(node, groups):
    """Interfaces that `inbound-interface` or `outbound-interface` of a rule names"""
    try:
        if 'group' in node:
            return members(groups, 'interface-group', negated(one(node, 'group'))[1], 'interface')
        return [negated(n)[1] for n in node.get('name', {})]
    except Unclear:
        return []


def matching_interfaces(node, groups, universe):
    """Those in `universe` that the rule's `inbound-interface` or `outbound-interface` matches"""
    if set(node) == {'name'}:
        no, name = negated(one(node, 'name'))
        names = [name]
    elif set(node) == {'group'}:
        no, name = negated(one(node, 'group'))
        names = members(groups, 'interface-group', name, 'interface')
    else:
        raise Unclear('interface ' + ' '.join(node))
    hit = {i for i in universe if any(_interface_matches(n, i) for n in names)}
    return frozenset(universe - hit if no else hit)


def _side(node, side, groups, family):
    """`source` or `destination` -> yields (field, set) and ('condition', (name, yes))"""
    node = dict(node)
    for mask in ('address-mask', 'mac-address-mask'):
        if mask in node:
            yield 'unclear', f'{side} {mask}'
            node.pop(mask)
            node.pop(mask.removesuffix('-mask'), None)
            if mask == 'address-mask':
                node['group'] = {k: v for k, v in node.get('group', {}).items() if k != 'address-group'}
    for key, value in node.items():
        try:
            if key == 'address':
                no, text = negated(one(node, key))
                yield side, _without(p.addresses(family), _address(text, family), no)
            elif key == 'port':
                yield f'{side}_port', _ports(one(node, key))
            elif key in ('fqdn', 'mac-address'):
                no, text = negated(one(node, key))
                yield 'condition', (f'{side} is {text}', not no)
            elif key == 'geoip' and not set(value) - {'country-code', 'asn', 'inverse-match'}:
                what = ' or '.join(f"{k.replace('-code', '')} {', '.join(sorted(value[k]))}"
                                   for k in ('country-code', 'asn') if k in value)
                yield 'condition', (f'{side} in {what}', 'inverse-match' not in value)
            elif key == 'group':
                if 'dynamic-address-group' in value and {'domain-group', 'remote-group'} & set(value):
                    raise Unclear('dynamic group together with another group')  # VyOS ignores the other one
                for kind in value:
                    yield _group(value, kind, side, groups, family)
            else:
                raise Unclear(f'{side} {key}')
        except Unclear as e:
            yield 'unclear', str(e)


def _group(node, kind, side, groups, family):
    no, name = negated(one(node, kind))
    real = group_kind(kind, family)
    if kind in ('address-group', 'network-group'):
        found = members(groups, real, name, kind.removesuffix('-group'))
        return side, _without(p.addresses(family), p.union(*(_address(m, family) for m in found)), no)
    if kind == 'port-group':
        found = members(groups, kind, name, 'port')
        return f'{side}_port', _without(p.PORTS, p.union([_port(m) for m in found]), no)
    if kind == 'domain-group':
        text = f"{side} in domain group {name} ({', '.join(sorted(members(groups, kind, name, 'address')))})"
    elif kind == 'mac-group':
        text = f"{side} in MAC group {name} ({', '.join(sorted(members(groups, kind, name, 'mac-address')))})"
    elif kind == 'remote-group':
        text = f"{side} in remote group {name} ({', '.join(members(groups, kind, name, 'url'))})"
    elif kind == 'dynamic-address-group':
        text = f'{side} in dynamic group {name}'
    else:
        raise Unclear(f'{side} group {kind}')
    return 'condition', (text, not no)


# --- the whole rule --------------------------------------------------------

def match(rule, groups, family, inbound, outbound, state='new'):
    """Box of the packets the rule matches, None if it can't match any in this state.
    inbound/outbound: the interfaces in question"""
    box = p.everything(family, inbound, outbound)
    conditions = {}
    found = []
    for key, node in rule.items():
        try:
            if key in NO_MATCH:
                continue
            if key == 'state':
                if state not in node:
                    return None
            elif key == 'protocol':
                found.append((key, _protocol(one(rule, key))))
            elif key in ('source', 'destination'):
                found += _side(node, key, groups, family)
                if any(f == f'{key}_port' for f, _ in found) and one(rule, 'protocol') not in ('tcp', 'udp', 'tcp_udp'):
                    raise Unclear('port without protocol tcp or udp')
            elif key in ('icmp', 'icmpv6'):
                n = p.ICMP6 if key == 'icmpv6' else p.ICMP
                found += [('protocol', ((n, n),)), ('icmp', _icmp(node, family))]
            elif key in ('inbound-interface', 'outbound-interface'):
                field = key.removesuffix('-interface')
                found.append((field, matching_interfaces(node, groups, getattr(box, field))))
            elif key == 'connection-status' and one(node, 'nat') in ('destination', 'source'):
                found.append(('condition', (TRANSLATED if one(node, 'nat') == 'destination' else
                                            'source was translated by NAT', True)))
            elif key in CONDITIONS:
                found.append(('condition', ('; '.join(set_lines({key: node})), True)))
            else:
                raise Unclear(' '.join(set_lines({key: node})[:1]))
        except Unclear as e:
            found.append(('unclear', str(e)))
    for field, value in found:
        if field == 'unclear':
            field, value = 'condition', (f'?{value}', True)
        if field == 'condition':
            if conditions.setdefault(*value) != value[1]:
                return None
        elif field in ('inbound', 'outbound'):
            box = box._replace(**{field: getattr(box, field) & value})
        else:
            box = box._replace(**{field: p.intersect(getattr(box, field), value)})
    box = box._replace(conditions=frozenset(conditions.items()))
    return box if all(box[:8]) else None
