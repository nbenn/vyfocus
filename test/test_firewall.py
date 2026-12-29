"""Firewall semantics. The names of the tests say what VyOS does; the sources are
nftables.j2, nftables-zone.j2 and firewall.py in vyos-1x and the zone page of the docs."""
import ipaddress
import random
import unittest

from test.helpers import ZONES, ask, config, kind, packet, rules
from vyfocus import packets as p
from vyfocus.firewall import NO_ZONE, ROUTER, Firewall

LAN_DMZ = 'firewall zone dmz from lan firewall name A'


def lan_dmz(*lines, more=''):
    """Rule set A between lan and dmz"""
    return config(ZONES, LAN_DMZ, rules('A', *lines), more)


class Zones(unittest.TestCase):
    def test_no_rule_set_uses_default_action_of_target(self):
        self.assertEqual(ask(config(ZONES), 'lan', 'dmz'), 'drop')
        self.assertEqual(ask(config(ZONES, 'firewall zone dmz default-action reject'), 'lan', 'dmz'), 'reject')

    def test_direction(self):
        cfg = lan_dmz('default-action accept')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'all')
        self.assertEqual(kind(cfg, 'dmz', 'lan'), 'none')

    def test_families_are_separate(self):
        cfg = config(ZONES, 'firewall zone dmz from lan firewall ipv6-name B',
                     rules('B', 'default-action accept', family='ipv6'))
        self.assertEqual(kind(cfg, 'lan', 'dmz', 'ipv6'), 'all')
        self.assertEqual(kind(cfg, 'lan', 'dmz', 'ipv4'), 'none')

    def test_default_firewall(self):
        cfg = config(ZONES, LAN_DMZ, rules('A', 'default-action drop'), rules('D', 'default-action accept'),
                     'firewall zone dmz default-firewall name D')
        self.assertEqual(kind(cfg, 'wan', 'dmz'), 'all')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'none')
        self.assertEqual(kind(cfg, 'local', 'dmz'), 'all')

    def test_default_firewall_applies_per_family(self):
        cfg = config(ZONES, 'firewall zone dmz from lan firewall ipv6-name B', rules('B', family='ipv6'),
                     rules('D', 'default-action accept'), 'firewall zone dmz default-firewall name D')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'all')

    def test_from_router_default_firewall_only_without_any_from(self):
        # firewall.py get_config: `if local_zone in from ... elif default_firewall`
        cfg = config(ZONES, 'firewall zone dmz from local firewall ipv6-name B', rules('B', family='ipv6'),
                     rules('D', 'default-action accept'), 'firewall zone dmz default-firewall name D')
        self.assertEqual(kind(cfg, 'local', 'dmz'), 'none')

    def test_from_router_uses_default_action_of_local_zone(self):
        cfg = config(ZONES, 'firewall zone local default-action reject')
        self.assertEqual(ask(cfg, 'local', 'dmz'), 'reject')
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'drop')

    def test_router_to_itself(self):
        self.assertEqual(kind(config(ZONES), 'local', 'local'), 'all')

    def test_without_local_zone_router_is_open(self):
        cfg = config(ZONES.replace('firewall zone local local-zone', ''))
        self.assertEqual(kind(cfg, 'wan', ROUTER), 'all')
        self.assertEqual(kind(cfg, ROUTER, 'wan'), 'all')

    def test_intra_zone(self):
        self.assertEqual(kind(config(ZONES), 'lan', 'lan'), 'all')
        self.assertEqual(kind(config(ZONES, 'firewall zone lan intra-zone-filtering action drop'), 'lan', 'lan'), 'none')
        cfg = config(ZONES, 'firewall zone lan intra-zone-filtering firewall name A',
                     rules('A', '10 action accept', '10 protocol icmp'))
        self.assertEqual(kind(cfg, 'lan', 'lan'), 'some')
        # Only for the family that has a rule set
        self.assertEqual(kind(cfg, 'lan', 'lan', 'ipv6'), 'all')

    def test_interface_without_zone(self):
        cfg = config(ZONES, 'interfaces ethernet eth9 address 192.0.2.129/25')
        self.assertEqual(kind(cfg, 'lan', NO_ZONE), 'all')     # nothing filters
        self.assertEqual(kind(cfg, NO_ZONE, 'lan'), 'none')    # default action of lan
        self.assertEqual(kind(cfg, 'local', NO_ZONE), 'none')  # default action of local
        self.assertEqual(kind(cfg, NO_ZONE, NO_ZONE), 'all')

    def test_who_counts_as_without_zone(self):
        cfg = config(ZONES, 'interfaces ethernet eth8 address 192.0.2.129/25', 'interfaces ethernet eth8 disable',
                     'interfaces loopback lo address 192.0.2.200/32', 'interfaces ethernet eth7 mtu 1500',
                     'interfaces bridge br0 address 198.51.100.129/25', 'interfaces bridge br0 vrf red',
                     'firewall zone lan member vrf red', 'interfaces ethernet eth3 vif 5 address 198.51.100.65/27',
                     'firewall zone lan member interface eth3*')
        self.assertIsNone(Firewall(cfg).zone(NO_ZONE))

    def test_zones_sharing_an_interface_are_unclear(self):
        cfg = config(ZONES, 'firewall zone wan member interface eth*', LAN_DMZ, rules('A', 'default-action accept'))
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'unclear')

    def test_missing_rule_set_is_unclear(self):
        self.assertEqual(kind(config(ZONES, LAN_DMZ), 'lan', 'dmz'), 'unclear')


class RuleSets(unittest.TestCase):
    def test_default_action_is_drop(self):
        cfg = lan_dmz('10 action accept', '10 protocol tcp', '10 destination port 80')
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'accept')
        self.assertEqual(ask(cfg, 'lan', 'dmz', dport=81), 'drop')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'some')

    def test_first_match_wins_in_numeric_order(self):
        cfg = lan_dmz('100 action accept', '20 action drop', '20 source address 192.0.2.10', '9 action reject',
                      '9 source address 192.0.2.10', '9 protocol udp')
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'drop')
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='udp'), 'reject')
        self.assertEqual(ask(cfg, 'lan', 'dmz', src='192.0.2.11'), 'accept')

    def test_all_except(self):
        cfg = lan_dmz('default-action accept', '10 action drop', '10 source address 192.0.2.10')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'except')

    def test_disabled_rule(self):
        self.assertEqual(kind(lan_dmz('10 action accept', '10 disable'), 'lan', 'dmz'), 'none')

    def test_return_and_continue_from_the_zones_rule_set_accept(self):
        # nftables-zone.j2: `jump NAME_x`, then `return` into a base chain with policy accept
        self.assertEqual(kind(lan_dmz('default-action return'), 'lan', 'dmz'), 'all')
        self.assertEqual(kind(lan_dmz('default-action continue'), 'lan', 'dmz'), 'all')
        cfg = lan_dmz('10 action return', '10 protocol udp')
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='udp'), 'accept')
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='tcp'), 'drop')

    def test_continue_goes_to_next_rule(self):
        cfg = lan_dmz('10 action continue', '20 action accept', '20 protocol tcp')
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'accept')
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='udp'), 'drop')

    def test_jump_to_set_without_default_action_drops(self):
        cfg = lan_dmz('10 action jump', '10 jump-target B', '20 action accept',
                      more=rules('B', '10 action accept', '10 protocol icmp'))
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='icmp'), 'accept')
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'drop')

    def test_jump_and_return(self):
        cfg = lan_dmz('10 action jump', '10 jump-target B', '10 protocol tcp', '20 action accept',
                      more=rules('B', 'default-action drop', '10 action return', '10 destination port 80'))
        cfg['firewall']['ipv4']['name']['B']['rule']['10']['protocol'] = {'tcp': {}}
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'accept')
        self.assertEqual(ask(cfg, 'lan', 'dmz', dport=81), 'drop')
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='udp'), 'accept')

    def test_default_jump(self):
        cfg = lan_dmz('default-action jump', 'default-jump-target B', more=rules('B', 'default-action reject'))
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'reject')

    def test_jump_loop_is_unclear(self):
        cfg = lan_dmz('10 action jump', '10 jump-target A')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'unclear')

    def test_queue_and_synproxy_are_unclear(self):
        for action in ('queue', 'synproxy'):
            self.assertEqual(kind(lan_dmz(f'10 action {action}', '10 protocol tcp'), 'lan', 'dmz'), 'unclear')

    def test_offload_is_no_verdict(self):
        cfg = lan_dmz('10 action offload', '10 offload-target x')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'none')


class States(unittest.TestCase):
    def test_new_connections(self):
        cfg = lan_dmz('10 action accept', '10 state established', '20 action accept', '20 state new',
                      '20 protocol tcp', '30 action drop', '30 state invalid')
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'accept')
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='udp'), 'drop')
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='udp', state='established'), 'accept')

    def replies(self, *texts):
        fw = Firewall(config(ZONES, LAN_DMZ, rules('A', '10 action accept', '10 protocol tcp'), *texts))
        return fw.replies(fw.access(fw.zone('lan'), fw.zone('dmz'), 'ipv4'))

    def test_replies(self):
        self.assertTrue(self.replies())
        self.assertFalse(self.replies('firewall global-options state-policy established action accept'))
        self.assertTrue(self.replies('firewall global-options state-policy established action drop'))
        back = 'firewall zone lan from dmz firewall name B'
        self.assertFalse(self.replies(back, rules('B', '10 action accept', '10 state established')))
        self.assertTrue(self.replies(back, rules('B', '10 action accept', '10 state related')))
        self.assertFalse(self.replies(back, rules('B', '10 action accept', '10 protocol tcp')))


class BaseChains(unittest.TestCase):
    OPEN = (LAN_DMZ, rules('A', 'default-action accept'))

    def test_accept_goes_on_to_the_zones(self):
        cfg = config(ZONES, 'firewall ipv4 forward filter rule 10 action accept')
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'drop')

    def test_drop_is_final(self):
        cfg = config(ZONES, *self.OPEN, 'firewall ipv4 forward filter rule 10 action drop',
                     'firewall ipv4 forward filter rule 10 inbound-interface name eth1',
                     'firewall ipv4 forward filter rule 10 protocol udp')
        self.assertEqual(ask(cfg, 'lan', 'dmz', proto='udp'), 'drop')
        self.assertEqual(ask(cfg, 'lan', 'dmz'), 'accept')

    def test_default_drop(self):
        cfg = config(ZONES, *self.OPEN, 'firewall ipv4 forward filter default-action drop')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'none')

    def test_input_and_output(self):
        cfg = config(ZONES.replace('firewall zone local local-zone', ''),
                     'firewall ipv4 input filter default-action drop',
                     'firewall ipv4 input filter rule 10 action accept',
                     'firewall ipv4 input filter rule 10 protocol icmp')
        self.assertEqual(kind(cfg, 'wan', ROUTER), 'some')
        self.assertEqual(kind(cfg, ROUTER, 'wan'), 'all')

    def test_raw_chains_are_flagged(self):
        def cautions(*texts):
            fw = Firewall(config(ZONES, *self.OPEN, *texts))
            return fw.access(fw.zone('lan'), fw.zone('dmz'), 'ipv4').cautions
        self.assertFalse(cautions())
        self.assertFalse(cautions('firewall ipv4 prerouting raw rule 10 action notrack'))
        self.assertTrue(cautions('firewall ipv4 prerouting raw rule 10 action drop'))
        self.assertTrue(cautions('policy route X interface eth1', 'policy route X rule 10 action drop'))
        self.assertFalse(cautions('policy route X interface eth0', 'policy route X rule 10 action drop'))


class Matches(unittest.TestCase):
    def accepts(self, rule, more='', **fields):
        lines = ['10 action accept'] + [f'10 {line}' for line in rule.split('; ')]
        return ask(lan_dmz(*lines, more=more), 'lan', 'dmz', **fields) == 'accept'

    def test_addresses(self):
        self.assertTrue(self.accepts('source address 192.0.2.0/28'))
        self.assertFalse(self.accepts('source address 192.0.2.0/29'))
        self.assertTrue(self.accepts('source address 192.0.2.9-192.0.2.11'))
        self.assertFalse(self.accepts('source address !192.0.2.0/24'))
        self.assertTrue(self.accepts('source address !192.0.2.11'))

    def test_groups(self):
        group = 'firewall group network-group N network 192.0.2.0/28\nfirewall group network-group M include N'
        self.assertTrue(self.accepts('source group network-group N', group))
        self.assertTrue(self.accepts('source group network-group M', group))
        self.assertFalse(self.accepts('source group network-group !M', group))
        self.assertTrue(self.accepts('source group network-group !M', group, src='192.0.2.99'))

    def test_empty_group(self):
        group = 'firewall group address-group E description empty'
        self.assertFalse(self.accepts('source group address-group E', group))
        self.assertTrue(self.accepts('source group address-group !E', group))

    def test_ipv6_groups_have_their_own_name(self):
        cfg = config(ZONES, 'firewall zone dmz from lan firewall ipv6-name B',
                     rules('B', '10 action accept', '10 source group address-group G', family='ipv6'),
                     'firewall group ipv6-address-group G address 2001:db8:1::10',
                     'firewall group address-group G address 192.0.2.1')
        self.assertEqual(ask(cfg, 'lan', 'dmz', 'ipv6'), 'accept')
        self.assertEqual(ask(cfg, 'lan', 'dmz', 'ipv6', src='2001:db8:1::11'), 'drop')

    def test_ports(self):
        self.assertTrue(self.accepts('protocol tcp; destination port 22,80-90'))
        self.assertTrue(self.accepts('protocol tcp; destination port http'))
        self.assertTrue(self.accepts('protocol tcp_udp; destination port 80', proto='udp'))
        self.assertFalse(self.accepts('protocol tcp; destination port !80'))
        self.assertFalse(self.accepts('protocol tcp; destination port !22,443'))  # 443 only, 22 excluded
        group = 'firewall group port-group W port 80\nfirewall group port-group W port 443'
        self.assertTrue(self.accepts('protocol tcp; destination group port-group W', group))
        self.assertFalse(self.accepts('protocol tcp; destination group port-group !W', group))

    def test_protocols(self):
        self.assertTrue(self.accepts('protocol all', proto='gre'))
        self.assertTrue(self.accepts('protocol 47', proto='gre'))
        self.assertTrue(self.accepts('protocol !tcp', proto='gre'))
        self.assertFalse(self.accepts('protocol !tcp_udp', proto='udp'))

    def test_icmp(self):
        self.assertTrue(self.accepts('protocol icmp; icmp type-name echo-request', proto='icmp'))
        self.assertFalse(self.accepts('protocol icmp; icmp type 3', proto='icmp'))
        self.assertTrue(self.accepts('icmp type 8; icmp code 0', proto='icmp'))
        self.assertFalse(self.accepts('icmp type 8', proto='tcp'))

    def test_interfaces(self):
        more = 'firewall zone lan member interface eth3\nfirewall group interface-group G interface eth3'
        self.assertTrue(self.accepts('inbound-interface name eth1', more))
        self.assertFalse(self.accepts('inbound-interface name eth3', more))
        self.assertTrue(self.accepts('inbound-interface name eth*', more, inb='eth3'))
        self.assertTrue(self.accepts('inbound-interface group G', more, inb='eth3'))
        self.assertFalse(self.accepts('inbound-interface group !G', more, inb='eth3'))
        # A packet to the router has no outgoing interface
        cfg = config(ZONES, 'firewall zone local from lan firewall name A',
                     rules('A', '10 action accept', '10 outbound-interface name eth1'))
        self.assertEqual(kind(cfg, 'lan', 'local'), 'none')

    def test_undecidable_is_a_condition(self):
        group = 'firewall group domain-group D address a.example'
        for rule in ('source group domain-group D', 'source fqdn a.example', 'source mac-address 00:00:5e:00:53:01',
                     'source geoip country-code ch', 'time weekdays Mon', 'limit rate 5/minute', 'tcp flags syn',
                     'connection-status nat destination'):
            with self.subTest(rule):
                fw = Firewall(lan_dmz('10 action accept', f'10 {rule}', more=group))
                access = fw.access(fw.zone('lan'), fw.zone('dmz'), 'ipv4')
                self.assertEqual(access.kind, 'some')
                self.assertTrue(all(b.conditions for b in access.allowed))

    def test_same_condition_twice(self):
        # Accepting D after dropping D accepts nothing
        cfg = lan_dmz('10 action drop', '10 source group domain-group D', '20 action accept',
                      '20 source group domain-group D', more='firewall group domain-group D address a.example')
        self.assertEqual(kind(cfg, 'lan', 'dmz'), 'none')

    def test_not_understood_is_unclear(self):
        for rule in ('brand-new-option x', 'source brand-new x', 'protocol nonsense', 'source address-mask 0.0.0.255',
                     'protocol tcp; destination port nonsense', 'source group address-group MISSING',
                     'destination port 80', 'protocol gre; destination port 80', 'icmp type-name nonsense',
                     'source address 2001:db8::1', 'protocol tcp; protocol udp'):
            with self.subTest(rule):
                lines = [f'10 {line}' for line in rule.split('; ')]
                self.assertEqual(kind(lan_dmz('10 action accept', *lines), 'lan', 'dmz'), 'unclear')
                # Also as a drop rule in front of an accept
                self.assertEqual(kind(lan_dmz('10 action drop', *lines, 'default-action accept'), 'lan', 'dmz'),
                                 'unclear')

    def test_not_understood_without_effect(self):
        # Dropped with or without the odd rule
        self.assertEqual(kind(lan_dmz('10 action drop', '10 brand-new-option x'), 'lan', 'dmz'), 'none')


PORTS = """
interfaces ethernet eth0 address 203.0.113.2/24
interfaces ethernet eth1 address 192.0.2.1/24
interfaces ethernet eth2 address 198.51.100.1/24
interfaces ethernet eth3 address 198.51.100.129/28
"""
FORWARD = 'firewall ipv4 forward filter'


def named(*texts):
    return [z.name for z in Firewall(config(*texts)).zones]


class WithoutZones(unittest.TestCase):
    """Interfaces that the rules treat alike take the place of a zone"""

    def test_no_firewall_at_all(self):
        cfg = config(PORTS)
        self.assertEqual(named(PORTS), ['eth0, eth1 and 2 more', ROUTER])
        self.assertEqual({Firewall(cfg).access(a, b, 'ipv6').kind for a, b in Firewall(cfg).pairs()}, {'all'})

    def test_interfaces_that_rules_tell_apart(self):
        rule = f'{FORWARD} rule 10 action accept\n{FORWARD} rule 10 '
        self.assertEqual(named(PORTS, rule + 'inbound-interface name eth0'), ['eth0', 'eth1, eth2, eth3', ROUTER])
        self.assertEqual(named(PORTS, rule + 'outbound-interface name !eth0'), ['eth0', 'eth1, eth2, eth3', ROUTER])
        group = 'firewall group interface-group {} interface {}'.format
        self.assertEqual(named(PORTS, rule + 'inbound-interface group IN', group('IN', 'eth1'), group('IN', 'eth2')),
                         ['eth0, eth3', 'IN', ROUTER])
        self.assertEqual(named(PORTS, rule + 'inbound-interface name eth0', f'{FORWARD} rule 10 disable'),
                         ['eth0, eth1 and 2 more', ROUTER])
        # Only the rule knows this one, and a port of a bridge never shows up in the firewall
        self.assertEqual(named(PORTS, rule + 'inbound-interface name l2tp*'),
                         ['eth0, eth1 and 2 more', 'l2tp*', ROUTER])
        self.assertEqual(named('interfaces ethernet eth1 mtu 1500', 'interfaces bridge br0 member interface eth1',
                               'interfaces bridge br0 address 192.0.2.1/24', rule + 'inbound-interface name eth1'),
                         ['br0', ROUTER])

    def test_verdicts(self):
        cfg = config(PORTS, f'{FORWARD} default-action drop', f'{FORWARD} rule 10 action accept',
                     f'{FORWARD} rule 10 inbound-interface name eth1', f'{FORWARD} rule 20 action accept',
                     f'{FORWARD} rule 20 outbound-interface name eth2', f'{FORWARD} rule 20 protocol tcp',
                     f'{FORWARD} rule 20 destination port 443')
        self.assertEqual(kind(cfg, 'eth1', 'eth2'), 'all')
        self.assertEqual(kind(cfg, 'eth0, eth3', 'eth1'), 'none')
        self.assertEqual(kind(cfg, 'eth0, eth3', 'eth2'), 'some')
        self.assertEqual(ask(cfg, 'eth0, eth3', 'eth2', dport=443), 'accept')
        self.assertEqual(ask(cfg, 'eth0, eth3', 'eth2', dport=80), 'drop')
        # input and output are chains of their own
        self.assertEqual(kind(cfg, 'eth1', ROUTER), 'all')
        self.assertEqual(kind(cfg, ROUTER, 'eth1'), 'all')

    def test_accept_from_some_is_not_all_except(self):
        cfg = config(PORTS, f'{FORWARD} default-action drop', f'{FORWARD} rule 10 action accept',
                     f'{FORWARD} rule 10 source address 192.0.2.0/24')
        self.assertEqual(kind(cfg, 'eth0, eth1 and 2 more', 'eth0, eth1 and 2 more'), 'some')

    def test_return_from_the_base_chain_accepts(self):
        cfg = config(PORTS, f'{FORWARD} default-action drop', f'{FORWARD} rule 10 action return')
        self.assertEqual(kind(cfg, 'eth0, eth1 and 2 more', 'eth0, eth1 and 2 more'), 'all')

    def test_replies(self):
        rule = f"""{FORWARD} default-action drop
            {FORWARD} rule 10 action accept
            {FORWARD} rule 10 inbound-interface name eth1"""
        back = f'{FORWARD} rule 5 action accept\n{FORWARD} rule 5 state established'
        for texts, lost in (((rule,), True), ((rule, back), False)):
            fw = Firewall(config(PORTS, *texts))
            access = fw.access(fw.zone('eth1'), fw.zone('eth0, eth2, eth3'), 'ipv4')
            self.assertEqual(bool(fw.replies(access)), lost)

    def test_vrf(self):
        # nftables-zone.j2: packets come in through the VRF, but leave through the interface
        base = (PORTS, 'interfaces ethernet eth3 vrf MGMT', 'vrf name MGMT table 100', f'{FORWARD} default-action drop',
                f'{FORWARD} rule 5 action accept', f'{FORWARD} rule 5 state established',
                f'{FORWARD} rule 10 action accept')
        cfg = config(*base, f'{FORWARD} rule 10 inbound-interface name MGMT')
        fw = Firewall(cfg)
        self.assertEqual([z.name for z in fw.zones], ['eth0, eth1, eth2', 'eth3', ROUTER])
        self.assertEqual(kind(cfg, 'eth3', 'eth0, eth1, eth2'), 'all')
        self.assertEqual(kind(cfg, 'eth0, eth1, eth2', 'eth3'), 'none')
        self.assertFalse(fw.replies(fw.access(fw.zone('eth3'), fw.zone('eth0, eth1, eth2'), 'ipv4')))
        cfg = config(*base, f'{FORWARD} rule 10 outbound-interface name eth3')
        self.assertEqual(kind(cfg, 'eth0, eth1, eth2', 'eth3'), 'all')


class AgainstSimpleInterpreter(unittest.TestCase):
    """Random rule sets, decided once with sets of packets and once packet by packet"""
    ADDRESSES = ['192.0.2.0/29', '192.0.2.4', '!192.0.2.4', '192.0.2.3-192.0.2.12', '!192.0.2.8/29']
    PORTS = ['80', '!80', '79-81', '80,443', '!80,!443', '!80,443']
    ACTIONS = ['accept', 'drop', 'reject', 'return', 'continue', 'jump']

    def random_rule(self, r, target):
        rule = {'action': {r.choice(self.ACTIONS if target else self.ACTIONS[:-1]): {}}}
        if 'jump' in rule['action']:
            rule['jump-target'] = {target: {}}
        if r.random() < .6:
            rule['protocol'] = {r.choice(['tcp', 'udp', 'tcp_udp', '!tcp', 'icmp']): {}}
        if r.random() < .5:
            rule['source'] = {'address': {r.choice(self.ADDRESSES): {}}}
        if not {'!tcp', 'icmp'} & set(rule.get('protocol', {'icmp': {}})) and r.random() < .7:
            rule['destination'] = {'port': {r.choice(self.PORTS): {}}}
        if r.random() < .1:
            rule['disable'] = {}
        return rule

    @staticmethod
    def matches(rule, pkt):
        def value(*path):
            node = rule
            for x in path:
                node = node.get(x, {})
            return next(iter(node), None)
        proto, addr, port = value('protocol'), value('source', 'address'), value('destination', 'port')
        if proto and ((pkt['proto'] in proto.lstrip('!').split('_')) == proto.startswith('!')):
            return False
        if addr:
            plain, ip = addr.lstrip('!'), ipaddress.ip_address(pkt['src'])
            if '-' in plain:
                first, last = map(ipaddress.ip_address, plain.split('-'))
                inside = first <= ip <= last
            else:
                inside = ip in ipaddress.ip_network(plain)
            if inside == addr.startswith('!'):
                return False
        if port:
            def inside(x):
                first, _, last = x.partition('-')
                return int(first) <= pkt['dport'] <= int(last or first)
            yes = [x for x in port.split(',') if x[0] != '!']
            if yes and not any(map(inside, yes)) or any(inside(x[1:]) for x in port.split(',') if x[0] == '!'):
                return False
        return True

    def interpret(self, sets, name, pkt):
        """accept, drop, reject, or None for "no verdict" """
        for _, rule in sorted(sets[name]['rule'].items(), key=lambda x: int(x[0])):
            if 'disable' in rule or not self.matches(rule, pkt):
                continue
            action = next(iter(rule['action']))
            if action == 'jump':
                verdict = self.interpret(sets, next(iter(rule['jump-target'])), pkt)
                if verdict:
                    return verdict
            elif action == 'return':
                return None
            elif action != 'continue':
                return action
        default = next(iter(sets[name].get('default-action', {'drop': {}})))
        return None if default in ('return', 'continue') else default

    def test_random(self):
        r = random.Random(1)
        for run in range(150):
            sets = {name: {'rule': {str(n): self.random_rule(r, target) for n in r.sample(range(1, 200), 6)}}
                    for name, target in (('A', 'B'), ('B', 'C'), ('C', None))}
            for s in sets.values():
                if r.random() < .7:
                    s['default-action'] = {r.choice(['accept', 'drop', 'return', 'continue']): {}}
            cfg = config(ZONES, LAN_DMZ)
            cfg['firewall']['ipv4'] = {'name': sets}
            fw = Firewall(cfg)
            outcomes = fw.access(fw.zone('lan'), fw.zone('dmz'), 'ipv4').outcomes
            shown = p.simplify([o.box for o in outcomes if o.verdict == 'accept'], 'ipv4')
            for _ in range(40):
                pkt = {'proto': r.choice(['tcp', 'udp', 'icmp']), 'src': f'192.0.2.{r.randrange(16)}',
                       'dport': r.choice([79, 80, 81, 443, 5000])}
                want = self.interpret(sets, 'A', pkt) or 'accept'
                point = p.Box(**{**packet(**pkt), 'inbound': frozenset({'eth1'}), 'outbound': frozenset({'eth2'})})
                got = [o.verdict for o in outcomes if p.box_intersect(o.box, point)]
                self.assertEqual(got, [want], (run, pkt, sets))
                self.assertEqual(bool(p.common(shown, [point])), want == 'accept', (run, pkt, sets))

    def test_random_without_zones(self):
        r = random.Random(2)
        for run in range(100):
            sets = {name: {'rule': {str(n): self.random_rule(r, target) for n in r.sample(range(1, 200), 6)}}
                    for name, target in (('A', 'B'), ('B', None))}
            base = {k: dict(v) for k, v in sets['A']['rule'].items()}
            ways = [(i, o) for i in ('eth0', 'eth1', 'eth2') for o in ('eth0', 'eth1', 'eth2')]
            for rule in base.values():
                for field in ('inbound', 'outbound'):
                    if r.random() < .4:
                        rule[f'{field}-interface'] = {'name': {r.choice(['eth0', '!eth0', 'eth1', 'eth*']): {}}}
            default = r.choice(['accept', 'drop', None])
            cfg = config(PORTS)
            cfg['firewall'] = {'ipv4': {'name': {'B': sets['B']}, 'forward': {'filter': {
                'rule': base, **({'default-action': {default: {}}} if default else {})}}}}
            fw = Firewall(cfg)
            zone = {i: z for z in fw.zones for i in z.interfaces}

            def meant(node, name):
                text = next(iter(node['name']))
                hit = name.startswith('eth') if text == 'eth*' else text.lstrip('!') == name
                return hit != text.startswith('!')
            for way in r.sample(ways, 4):
                own = {n: {k: v for k, v in x.items() if not k.endswith('-interface')} for n, x in base.items()
                       if all(meant(x[f], i) for f, i in zip(('inbound-interface', 'outbound-interface'), way) if f in x)}
                simple = {'A': {'rule': own, 'default-action': {default or 'accept': {}}}, 'B': sets['B']}
                outcomes = fw.access(zone[way[0]], zone[way[1]], 'ipv4').outcomes
                for _ in range(15):
                    pkt = {'proto': r.choice(['tcp', 'udp', 'icmp']), 'src': f'192.0.2.{r.randrange(16)}',
                           'dport': r.choice([79, 80, 81, 443, 5000])}
                    want = self.interpret(simple, 'A', pkt) or 'accept'
                    point = p.Box(**{**packet(**pkt), 'inbound': frozenset({way[0]}), 'outbound': frozenset({way[1]})})
                    got = [o.verdict for o in outcomes if p.box_intersect(o.box, point)]
                    self.assertEqual(got, [want], (run, way, pkt, cfg['firewall']))


if __name__ == '__main__':
    unittest.main()
