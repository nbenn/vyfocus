import json
import unittest

from test.helpers import ZONES, config, rules
from vyfocus.config import load_file, set_lines
from vyfocus.model import build

HOME = load_file('examples/home.set')


def cell(model, source, target, family='ipv4'):
    return next(c for c in model['access'][family]['cells'] if (c['from'], c['to']) == (source, target))


class Example(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = build(HOME)

    def test_is_json_without_secrets(self):
        text = json.dumps(self.model)
        for secret in ('notarealhash', 'ZXhhbXBsZ', 'not-a-real-token'):
            self.assertNotIn(secret, text)

    def test_names(self):
        allowed = cell(self.model, 'things', 'lan')['allowed'][0]
        self.assertEqual(allowed['source']['items'], [{'text': '192.0.2.80', 'name': 'scanner'}])
        self.assertEqual(allowed['service'], 'tcp 445')

    def test_order_of_zones(self):
        self.assertEqual([z['name'] for z in self.model['zones']][-3:], ['wan', 'local', '(no zone)'])

    def test_sections(self):
        m = self.model
        self.assertEqual([p['name'] for p in m['wireguard'][0]['peers']], ['phone', 'laptop'])
        self.assertEqual(m['dhcp'][0]['subnets'][0]['ranges'], ['192.0.2.30 - 192.0.2.62'])
        self.assertEqual([r['number'] for r in m['nat']], ['10', '100'])
        self.assertEqual(m['routing']['bgp']['neighbors'][0]['as'], '64501')
        self.assertEqual(m['dns']['forwarding']['domains'][0]['name'], 'home.example')
        self.assertEqual([s['name'] for s in m['ntp']['servers']], ['ntp1.example', 'ntp2.example'])
        vlan = next(n for n in m['networks'] if n['interface'] == 'eth1.20')
        self.assertEqual((vlan['zone'], vlan['vlan'], vlan['dns']), ('things', '20', ['192.0.2.65']))

    def test_unreached_rules(self):
        cfg = config(ZONES, 'firewall zone dmz from lan firewall name A',
                     rules('A', '10 action accept', '20 action drop', '20 protocol tcp'))
        self.assertEqual(cell(build(cfg), 'lan', 'dmz')['reached'], {'A': ['10']})


class Rest(unittest.TestCase):
    """Nothing gets lost: a setting is shown somewhere or is listed"""

    def rest(self, *lines):
        return [line for s in build(config(*lines))['rest'] for line in s['lines']]

    def test_unknown_settings_are_listed(self):
        for line in ('service brand-new thing x', 'interfaces ethernet eth1 mtu 9000', 'vpn ipsec interface eth0',
                     'interfaces wireguard wg0 peer a brand-new x', 'nat destination rule 10 brand-new x',
                     'nat source rule 10 translation options port-mapping random',
                     'service dhcp-server shared-network-name a subnet 192.0.2.0/24 brand-new x',
                     'service dns forwarding brand-new x', 'protocols bgp neighbor 192.0.2.1 brand-new x',
                     'protocols static route 192.0.2.0/24 brand-new x', 'firewall ipv4 prerouting raw rule 10 action drop',
                     'firewall bridge forward filter rule 10 action drop', 'firewall flowtable a interface eth0',
                     'firewall global-options all-ping disable', 'firewall zone a brand-new x', 'brand-new'):
            with self.subTest(line):
                self.assertEqual(self.rest(line), [line])

    def test_every_value_of_the_example_is_shown_or_listed(self):
        model = build(HOME)
        shown = json.dumps({k: v for k, v in model.items() if k != 'rest'})
        listed = {line for s in model['rest'] for line in s['lines']}
        for line in set_lines(HOME):
            value = line.split()[-1].strip("'")
            if line not in listed and not line.startswith('firewall') and 'subnet-id' not in line \
                    and '(removed)' not in line:
                self.assertTrue(value in shown or value.replace('-', '_') in shown, line)


class NoZones(unittest.TestCase):
    def test_without_zones_there_is_no_access_table(self):
        self.assertIsNone(build(config('interfaces ethernet eth0 address dhcp'))['access'])


if __name__ == '__main__':
    unittest.main()
