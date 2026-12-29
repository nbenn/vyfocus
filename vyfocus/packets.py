"""Sets of packets, for exact answers to "what does this rule set let through".

A `Box` is all packets with protocol in this set and source in that set and ...
Any set of packets is a list of boxes. Number sets are tuples of (first, last)
ranges, sorted and disjoint.

What can't be decided from the config (is this address in a domain group, is it
currently night) is a condition: a name plus yes or no. Splitting on conditions
like on any other field keeps the results exact.
"""
import functools
import ipaddress
from typing import NamedTuple

TCP, UDP, ICMP, ICMP6 = 6, 17, 1, 58
PORTS = ((0, 65535),)
PROTOCOLS = ((0, 255),)
ICMP_TYPES = ((0, 65535),)  # type * 256 + code


def addresses(family):
    return ((0, 2 ** (32 if family == 'ipv4' else 128) - 1),)


# --- number sets -----------------------------------------------------------

def union(*sets):
    out = []
    for first, last in sorted(r for s in sets for r in s):
        if out and first <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(last, out[-1][1]))
        else:
            out.append((first, last))
    return tuple(out)


@functools.lru_cache(100_000)
def intersect(a, b):
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        first, last = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if first <= last:
            out.append((first, last))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


@functools.lru_cache(100_000)
def subtract(a, b):
    out = []
    for first, last in a:
        for cut_first, cut_last in b:
            if cut_last < first or cut_first > last:
                continue
            if cut_first > first:
                out.append((first, cut_first - 1))
            first = cut_last + 1
        if first <= last:
            out.append((first, last))
    return tuple(out)


# --- boxes -----------------------------------------------------------------

class Box(NamedTuple):
    protocol: tuple
    source: tuple
    destination: tuple
    source_port: tuple = PORTS
    destination_port: tuple = PORTS
    icmp: tuple = ICMP_TYPES
    inbound: frozenset = frozenset({''})   # names of interfaces, '' is the router itself
    outbound: frozenset = frozenset({''})
    conditions: frozenset = frozenset()  # (name, True or False)


RANGES = Box._fields[:6]
FIELDS = Box._fields[:8]


def everything(family, inbound=('',), outbound=('',)):
    return Box(PROTOCOLS, addresses(family), addresses(family), inbound=frozenset(inbound),
               outbound=frozenset(outbound))


def _both(field, a, b):
    return intersect(a, b) if field in RANGES else a & b


def box_intersect(a, b):
    """None if the two have nothing in common"""
    conditions = a.conditions | b.conditions
    if len({name for name, _ in conditions}) < len(conditions):
        return None
    out = []
    for field, x, y in zip(FIELDS, a, b):
        both = x if x == y else _both(field, x, y)
        if not both:
            return None
        out.append(both)
    return Box(*out, conditions)


def box_subtract(a, b):
    """a without b, as a list of disjoint boxes"""
    if not box_intersect(a, b):
        return [a]
    out = []
    for field in FIELDS:
        mine, theirs = getattr(a, field), getattr(b, field)
        rest = subtract(mine, theirs) if field in RANGES else mine - theirs
        if rest:
            out.append(a._replace(**{field: rest}))
            a = a._replace(**{field: _both(field, mine, theirs)})
    for name, value in sorted(b.conditions - a.conditions):
        out.append(a._replace(conditions=a.conditions | {(name, not value)}))
        a = a._replace(conditions=a.conditions | {(name, value)})
    return out


def minus(boxes, others):
    for other in others:
        boxes = [rest for box in boxes for rest in box_subtract(box, other)]
    return boxes


def common(boxes, others):
    return [both for a in boxes for b in others if (both := box_intersect(a, b))]


def simplify(boxes, family):
    """The same packets in fewer and larger boxes, which may overlap: easier to read"""
    boxes = joined(boxes)
    if len(boxes) > 60:
        return boxes  # would take too long
    boxes = joined([_widen(b, boxes, family) for b in boxes])
    out = []
    for i, box in enumerate(boxes):
        if minus([box], out + boxes[i + 1:]):
            out.append(box)
    return out


def _widen(box, boxes, family):
    """Drops every restriction that isn't needed to stay within `boxes`"""
    for condition in sorted(box.conditions):
        wider = box._replace(conditions=box.conditions - {condition})
        if not minus([wider], boxes):
            box = wider
    whole = everything(family)
    for field in ('source_port', 'destination_port', 'icmp', 'protocol', 'source', 'destination'):
        wider = box._replace(**{field: getattr(whole, field)})
        if wider != box and not minus([wider], boxes):
            box = wider
    return box


def joined(boxes):
    """Joins boxes that differ in one field"""
    boxes = list(dict.fromkeys(boxes))
    joined = True
    while joined:
        joined = False
        for i, a in enumerate(boxes):
            for j in range(i + 1, len(boxes)):
                box = _join(a, boxes[j])
                if box:
                    boxes[i] = box
                    del boxes[j]
                    joined = True
                    break
            if joined:
                break
    return boxes


def _join(a, b):
    different = [f for f in Box._fields if getattr(a, f) != getattr(b, f)]
    if len(different) != 1:
        return None
    field = different[0]
    x, y = getattr(a, field), getattr(b, field)
    if field in RANGES:
        return a._replace(**{field: union(x, y)})
    if field != 'conditions':
        return a._replace(**{field: x | y})
    # "A and yes" + "A and no" = "A"
    odd = x ^ y
    if len(odd) == 2 and len({name for name, _ in odd}) == 1:
        return a._replace(conditions=x & y)
    return a if x < y else b if y < x else None


# --- addresses as text -----------------------------------------------------

def parse_address(text):
    """'192.0.2.1', '192.0.2.0/24' or '192.0.2.1-192.0.2.9' -> number set"""
    if '-' in text:
        first, last = (ipaddress.ip_address(x.strip()) for x in text.split('-'))
        if first.version != last.version or first > last:
            raise ValueError(text)
        return ((int(first), int(last)),)
    net = ipaddress.ip_network(text, strict=False)
    return ((int(net[0]), int(net[-1])),)


def show_addresses(numbers, family):
    """Number set -> list like ['192.0.2.0/24', '198.51.100.1-198.51.100.9']"""
    kind = ipaddress.IPv4Address if family == 'ipv4' else ipaddress.IPv6Address
    out = []
    for first, last in numbers:
        nets = list(ipaddress.summarize_address_range(kind(first), kind(last)))
        if last - first < 3:
            out += [str(kind(n)) for n in range(first, last + 1)]
        elif len(nets) > 1:
            out.append(f'{kind(first)}-{kind(last)}')
        else:
            out.append(str(nets[0]))
    return out


def show_numbers(numbers):
    return ', '.join(str(a) if a == b else f'{a}-{b}' for a, b in numbers)
