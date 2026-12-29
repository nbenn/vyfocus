"""What changes between two configs: first the effect on who may reach what, then the settings"""
from . import packets as p
from .config import set_lines
from .firewall import FAMILIES, NO_ZONE, Firewall, answers, split
from .model import Names, box_text, describe_box


def compare(old, new):
    """old, new: config trees -> plain data (JSON)"""
    before, after = Firewall(old), Firewall(new)
    names = Names(old), Names(new)
    out = {'allows': [], 'blocks': [], 'replies': [], 'unclear': [], 'zones': _zones(before, after), 'settings': []}
    # If one of them has no zones, both are looked at by interface
    zones = [{_key(z): z for z in f.zones} for f in (before, after)] if before.zoned and after.zoned \
        else split(before, after)
    for family in FAMILIES:
        for pair in dict.fromkeys((a, b) for side in zones for a in side for b in side):
            _pair(before, after, zones, pair, family, names, out)
    for section in dict.fromkeys([*old, *new]):
        a, b = (set_lines({section: t[section]}) if section in t else [] for t in (old, new))
        keep = set(a) & set(b)
        removed, added = [x for x in a if x not in keep], [x for x in b if x not in keep]
        if removed or added:
            out['settings'].append({'section': section, 'removed': removed, 'added': added})
    for key in ('allows', 'blocks', 'replies', 'unclear'):
        out[key] = grouped(out[key])
    out['access_changed'] = any(out[k] for k in ('allows', 'blocks', 'replies', 'unclear', 'zones'))
    out['changed'] = out['access_changed'] or bool(out['settings'])
    return out


def _key(zone):
    """The router is the same zone in both configs, whatever it is called"""
    return '(router)' if zone.local else zone.name


def _access(firewall, zones, pair, family):
    if pair[0] not in zones or pair[1] not in zones:
        return None
    return firewall.access(zones[pair[0]], zones[pair[1]], family)


def _outcome(firewall, side):
    """Everything that a comparison looks at"""
    policy = firewall.tree.get('global-options', {}).get('state-policy', {}).get('established')
    back = None if policy else firewall.access(side.target, side.source, side.family, 'established').outcomes
    return side.outcomes, side.cautions, policy, back


def _pair(before, after, zones, pair, family, names, out):
    sides = _access(before, zones[0], pair, family), _access(after, zones[1], pair, family)
    if all(sides) and _outcome(before, sides[0]) == _outcome(after, sides[1]):
        return
    allowed = _same_interfaces([s.allowed if s else [] for s in sides], sides)
    source, target = (sides[1] or sides[0]).source, (sides[1] or sides[0]).target
    title = {'from': source.label or source.name, 'to': target.label or target.name, 'family': family}

    def report(kind, boxes, i):
        for box in p.simplify(boxes, family):
            described = describe_box(box, sides[i], names[i])
            out[kind].append(title | {'text': box_text(described), 'packets': described})
    more, less = p.minus(allowed[1], allowed[0]), p.minus(allowed[0], allowed[1])
    report('allows', more, 1)
    report('blocks', less, 0)

    # Replies that get lost, to connections that were possible before
    lost = [f.replies(s) if s else [] for f, s in zip((before, after), sides)]
    old, *lost = _same_interfaces([answers(sides[0].allowed) if sides[0] else [], *lost], [sides[0], *sides],
                                  back=True)
    if p.common(p.minus(lost[1], lost[0]), old):
        out['replies'].append(title | {'text': 'replies to allowed connections are no longer accepted'})

    doubts = [(sorted(s.cautions), s.boxes('unclear')) if s else ([], []) for s in sides]
    if doubts[0] != doubts[1]:
        text = '; '.join(c for c in doubts[1][0] if c not in doubts[0][0]) or 'a rule that is not interpreted changed'
        out['unclear'].append(title | {'text': text})


def _same_interfaces(boxes, sides, back=False):
    """If no rule tells the interfaces of a zone apart, their names don't matter for the comparison"""
    fields = ('outbound', 'inbound') if back else ('inbound', 'outbound')
    def whole(zone):
        return frozenset(zone.interfaces or ['']), frozenset(zone.inbound or ['']), frozenset({'*'})
    for field, zone in zip(fields, ('source', 'target')):
        if all(getattr(b, field) in whole(getattr(s, zone))
               for bs, s in zip(boxes, sides) if s for b in bs):
            boxes = [[b._replace(**{field: frozenset({'*'})}) for b in bs] for bs in boxes]
    return boxes


def _zones(before, after):
    """Interfaces that change zones, zones that come and go"""
    if not before.zoned or not after.zoned:
        return [] if before.zoned == after.zoned else [f"the firewall {'now' if after.zoned else 'no longer'} uses zones"]
    out = []
    zones = [{_key(z): z for z in f.zones if z.real} for f in (before, after)]
    for name in zones[1].keys() - zones[0].keys():
        out.append(f'new zone {zones[1][name].name}')
    for name in zones[0].keys() - zones[1].keys():
        out.append(f'zone {zones[0][name].name} is gone')
    where = [{i: z.name for z in f.zones for i in z.interfaces} for f in (before, after)]
    for i in sorted(where[0].keys() | where[1].keys()):
        a, b = (w.get(i) for w in where)
        if a != b:
            what = 'is new in' if a is None else 'is gone from' if b is None else f'moves from {_zone(a)} to'
            out.append(f'interface {i} {what} {_zone(b or a)}')
    return sorted(out)


def _zone(name):
    return 'no zone' if name == NO_ZONE else f'zone {name}'


def grouped(entries):
    """The same change from several zones to one becomes one entry, `from` is then a list"""
    out = {}
    for e in entries:
        out.setdefault((e['to'], e['family'], e['text']), e | {'from': []})['from'].append(e['from'])
    return list(out.values())


def as_text(result):
    """For the terminal"""
    lines = []
    for key, word in (('allows', 'newly allows'), ('blocks', 'no longer allows'), ('replies', 'broken'),
                      ('unclear', 'unclear')):
        for entry in result[key]:
            family = ' (IPv6)' if entry['family'] == 'ipv6' else ''
            lines.append(f"{word}: {', '.join(entry['from'])} -> {entry['to']}{family}, {entry['text']}")
    lines += [f'zones: {text}' for text in result['zones']]
    if not lines:
        lines.append('no change in who may reach what')
    if result['settings']:
        lines += ['', 'changed settings:']
        for s in result['settings']:
            lines += [f'  - {x}' for x in s['removed']] + [f'  + {x}' for x in s['added']]
    return '\n'.join(lines)
