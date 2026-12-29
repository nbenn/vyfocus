"""Short way to write configs and ask about single packets"""
from vyfocus import packets as p, receive
from vyfocus.config import load
from vyfocus.exporter import cli, journal
from vyfocus.exporter.numbers import collect
from vyfocus.firewall import Firewall
from vyfocus.rules import PROTOCOLS

ZONES = """
interfaces ethernet eth0 address 203.0.113.2/24
interfaces ethernet eth1 address 192.0.2.1/24
interfaces ethernet eth2 address 198.51.100.1/24
firewall zone wan member interface eth0
firewall zone lan member interface eth1
firewall zone dmz member interface eth2
firewall zone local local-zone
"""


def config(*texts):
    lines = [line.strip() for text in texts for line in text.splitlines() if line.strip()]
    return load('\n'.join(f'set {line}' for line in lines))


def rules(name, *lines, family='ipv4'):
    """rules('A', '10 action accept') -> lines for rule set A"""
    return '\n'.join(f'firewall {family} name {name} ' + (line if line.startswith('default') else f'rule {line}')
                     for line in lines)


def packet(proto='tcp', src='192.0.2.10', dst='198.51.100.10', sport=40000, dport=80, icmp=8, inb=None, out=None,
           conditions=()):
    def point(n):
        return ((n, n),)
    return {'protocol': point(PROTOCOLS[proto]), 'source': p.parse_address(src), 'destination': p.parse_address(dst),
            'source_port': point(sport), 'destination_port': point(dport), 'icmp': point(icmp * 256),
            'inbound': inb and frozenset({inb}), 'outbound': out and frozenset({out}),
            'conditions': frozenset(conditions)}


def ask(cfg, source, target, family='ipv4', state='new', **fields):
    """What happens to one packet: accept, drop, reject or unclear"""
    fw = Firewall(cfg)
    a, b = fw.zone(source), fw.zone(target)
    result = fw.access(a, b, family, state)
    if family == 'ipv6':
        fields = {'src': '2001:db8:1::10', 'dst': '2001:db8:2::10', **fields}
    point = packet(**fields)
    point['inbound'] = point['inbound'] or frozenset([a.interfaces[0] if a.interfaces else ''])
    point['outbound'] = point['outbound'] or frozenset([b.interfaces[0] if b.interfaces else ''])
    hits = {o.verdict for o in result.outcomes if p.box_intersect(o.box, p.Box(**point))}
    assert len(hits) == 1, f'{len(hits)} verdicts for one packet: {hits}'
    return hits.pop()


def kind(cfg, source, target, family='ipv4'):
    fw = Firewall(cfg)
    return fw.access(fw.zone(source), fw.zone(target), family).kind


def numbers(run):
    """What a router with these answers is doing"""
    return collect(run)[0]


def entries(run, now, hours=2):
    """What has happened there, as the server gets it"""
    pushed = cli.streams(journal.collect(run, now - hours * 3600, now + 1), 'gateway')
    return receive.events(pushed).get('gateway', [])
