import contextlib
import io
import unittest

from test.helpers import ZONES, config, rules
from vyfocus.cli import main
from vyfocus.compare import as_text, compare

PAIR = 'firewall zone dmz from lan firewall name A'
STATE = 'firewall global-options state-policy established action accept'


def diff(old, new, base=(ZONES, PAIR, STATE)):
    return compare(config(*base, *old), config(*base, *new))


class Compare(unittest.TestCase):
    def test_same(self):
        self.assertFalse(diff([rules('A', '10 action accept')], [rules('A', '10 action accept')])['changed'])

    def test_newly_allowed(self):
        r = diff([rules('A', 'default-action drop')],
                 [rules('A', 'default-action drop', '10 action accept', '10 protocol tcp', '10 destination port 445')])
        self.assertEqual(as_text(r).splitlines()[0], 'newly allows: lan -> dmz, tcp 445, from any, to any')
        self.assertEqual(r['blocks'], [])

    def test_only_the_difference(self):
        rule = ('10 action accept', '10 protocol tcp')
        r = diff([rules('A', *rule, '10 destination port 80')], [rules('A', *rule, '10 destination port 80,443')])
        self.assertEqual([e['text'] for e in r['allows']], ['tcp 443, from any, to any'])

    def test_no_effect(self):
        """Other rules, same result: a change of settings, not of access"""
        r = diff([rules('A', '10 action accept', '10 protocol tcp_udp')],
                 [rules('A', '10 action accept', '10 protocol tcp', '20 action accept', '20 protocol udp',
                        '30 action accept', '30 protocol tcp', '30 destination port 22')])
        self.assertTrue(r['changed'])
        self.assertFalse(r['access_changed'])
        self.assertIn('no change in who may reach what', as_text(r))

    def test_order_matters(self):
        a, b = ('action accept', 'protocol tcp'), ('action drop', 'destination port 22', 'protocol tcp')
        old = rules('A', *(f'10 {x}' for x in b), *(f'20 {x}' for x in a))
        new = rules('A', *(f'30 {x}' for x in b), *(f'20 {x}' for x in a))
        self.assertEqual([e['text'] for e in diff([old], [new])['allows']], ['tcp 22, from any, to any'])

    def test_group_members(self):
        rule = rules('A', '10 action accept', '10 source group address-group G')
        group = 'firewall group address-group G address '
        r = diff([rule, group + '192.0.2.5'], [rule, group + '192.0.2.6'])
        self.assertIn('from 192.0.2.6,', r['allows'][0]['text'])
        self.assertIn('from 192.0.2.5,', r['blocks'][0]['text'])
        r = diff([rule.replace('address-group', 'domain-group'), 'firewall group domain-group G address a.example'],
                 [rule.replace('address-group', 'domain-group'), 'firewall group domain-group G address b.example'])
        self.assertTrue(r['allows'] and r['blocks'])

    def test_renamed_interface_is_no_new_access(self):
        rule = rules('A', '10 action accept')
        r = compare(config(ZONES, PAIR, STATE, rule), config(ZONES.replace('eth2', 'eth5'), PAIR, STATE, rule))
        self.assertEqual((r['allows'], r['blocks'], r['replies']), ([], [], []))
        self.assertEqual(r['zones'], ['interface eth2 is gone from zone dmz', 'interface eth5 is new in zone dmz'])

    def test_interface_changes_zone(self):
        r = compare(config(ZONES, 'firewall zone lan member interface eth7'),
                    config(ZONES, 'firewall zone dmz member interface eth7'))
        self.assertEqual(r['zones'], ['interface eth7 moves from zone lan to zone dmz'])
        self.assertTrue(r['access_changed'])

    def test_renamed_local_zone(self):
        r = compare(config(ZONES), config(ZONES.replace('zone local', 'zone self')))
        self.assertFalse(r['access_changed'])

    def test_lost_local_zone(self):
        r = compare(config(ZONES), config(ZONES.replace('firewall zone local local-zone', '')))
        self.assertTrue(any(e['to'] == '(router)' for e in r['allows']))

    def test_lost_replies(self):
        rule = rules('A', '10 action accept')
        r = compare(config(ZONES, PAIR, STATE, rule), config(ZONES, PAIR, rule))
        self.assertEqual([(e['from'], e['to']) for e in r['replies']], [(['lan'], 'dmz')])
        self.assertFalse(r['allows'])

    def test_not_understood(self):
        r = diff([rules('A', '10 action drop')], [rules('A', '10 action accept', '10 brand-new x')])
        self.assertIn('[unclear: brand-new x]', as_text(r))
        r = diff([rules('A', '10 action drop')], [rules('A', '10 action queue')])
        self.assertTrue(r['unclear'])


class WithoutZones(unittest.TestCase):
    PORTS = '\n'.join(ZONES.splitlines()[:4])
    LAN = """firewall ipv4 forward filter default-action drop
        firewall ipv4 forward filter rule 10 action accept
        firewall ipv4 forward filter rule 10 inbound-interface name eth1"""

    def test_by_interface(self):
        r = compare(config(self.PORTS, STATE, self.LAN),
                    config(self.PORTS, STATE, self.LAN, 'firewall ipv4 forward filter rule 20 action accept',
                           'firewall ipv4 forward filter rule 20 outbound-interface name eth2',
                           'firewall ipv4 forward filter rule 20 protocol icmp'))
        self.assertEqual([(e['from'], e['to'], e['text']) for e in r['allows']],
                         [(['eth0', 'eth2'], 'eth2', 'icmp, from any, to any')])
        self.assertEqual((r['blocks'], r['replies'], r['unclear'], r['zones']), ([], [], [], []))

    def test_same_rules_as_zones(self):
        """Moving to zones without an effect"""
        r = compare(config(self.PORTS, STATE, self.LAN), config(
            self.PORTS, STATE, rules('ALL', 'default-action accept'), 'firewall zone lan member interface eth1',
            'firewall zone rest member interface eth0', 'firewall zone rest member interface eth2',
            'firewall zone lan intra-zone-filtering action accept', 'firewall zone rest intra-zone-filtering action drop',
            'firewall zone rest from lan firewall name ALL'))
        self.assertEqual((r['allows'], r['replies']), ([], []))
        self.assertEqual({e['family'] for e in r['blocks']}, {'ipv6'})  # had no rules before
        self.assertEqual(r['zones'], ['the firewall now uses zones'])

    def test_lost_replies(self):
        r = compare(config(self.PORTS, STATE, self.LAN), config(self.PORTS, self.LAN))
        self.assertEqual({(*e['from'], e['to']) for e in r['replies']}, {('eth1', 'eth0, eth2')})

    def test_new_interface(self):
        r = compare(config(self.PORTS), config(self.PORTS, 'interfaces ethernet eth7 address 192.0.2.129/25'))
        self.assertIn('eth7', {e['to'] for e in r['allows']})


class CommandLine(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        old, new = 'examples/home.set', 'examples/home-changed.set'
        self.assertEqual(self.run_cli('compare', old, old)[0], 0)
        self.assertEqual(self.run_cli('compare', old, new)[0], 1)
        code, _, err = self.run_cli('compare', old, 'missing')
        self.assertEqual((code, err), (2, 'vyfocus: missing: No such file or directory\n'))

    def test_strip(self):
        out = self.run_cli('strip', 'examples/home.set')[1]
        self.assertNotIn('notarealhash', out)
        self.assertIn('(removed)', out)


if __name__ == '__main__':
    unittest.main()
