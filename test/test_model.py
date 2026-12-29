import json
import unittest

from test.helpers import ZONES, config, rules
from vyfocus.config import load_file, set_lines
from vyfocus.firewall import ROUTER
from vyfocus.model import build
from vyfocus.tables import TABLES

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
                     'firewall bridge forward filter rule 10 action drop',
                     'firewall global-options all-ping disable', 'firewall zone a brand-new x', 'brand-new'):
            with self.subTest(line):
                self.assertEqual(self.rest(line), [line])

    def test_every_value_of_the_example_is_shown_or_listed(self):
        model = build(HOME)
        shown = json.dumps({k: v for k, v in model.items() if k not in ('rest', 'lines')})
        listed = {line for s in model['rest'] for line in s['lines']}
        for line in set_lines(HOME):
            value = line.split()[-1].strip("'")
            if line not in listed and not line.startswith('firewall') and 'subnet-id' not in line \
                    and '(removed)' not in line and value != 'disable-password-authentication':  # shown as yes
                self.assertTrue(value in shown or value.replace('-', '_') in shown, line)


class Tables(unittest.TestCase):
    def test_nothing_is_lost(self):
        """For every table: each column gets its value, and what has no column is in `more`"""
        for page, title, path, keys, columns in TABLES:
            with self.subTest(title):
                item = path.replace('*', 'thing')
                lines = [f'{item} unheard-of 0value']
                for i, column in enumerate(columns.values(), 1):
                    end = f' sub {i}value' if column.endswith('*') else f' {i}value'
                    lines.append(f"{item} {column.replace('...', 'deep').replace('*', f'{i}name')}{end}")
                model = build(config(*lines))
                table = next(t for t in model['tables'] if t['title'] == title)
                self.assertEqual((table['page'], len(table['rows'])), (page, 1))
                shown = json.dumps({k: v for k, v in model.items() if k != 'lines'})
                for i in range(1, len(columns) + 1):
                    self.assertTrue(f'{i}value' in shown or f'{i}name' in shown, lines[i])
                self.assertIn('unheard-of 0value', json.dumps([table['rows'][0]['more'], model['rest']]))
                self.assertEqual(table['columns'], list(columns))

    def test_rows(self):
        model = build(config(
            'policy route-map OUT rule 10 action permit', 'policy route-map OUT rule 10 match ip address prefix-list MINE',
            'policy route-map OUT rule 20 action deny', 'high-availability vrrp group LAN disable',
            'high-availability vrrp group LAN no-preempt', 'service ssh port 22', 'service ssh', 'protocols ospf area 0 network 192.0.2.0/24'))
        tables = {t['title']: t for t in model['tables']}
        self.assertEqual([(r['names'], r['cells']) for r in tables['Route maps']['rows']],
                         [(['OUT', '10'], [['permit'], ['ip address prefix-list MINE']]), (['OUT', '20'], [['deny'], []])])
        self.assertTrue(tables['VRRP']['rows'][0]['disabled'])
        self.assertEqual(tables['VRRP']['rows'][0]['cells'], [['yes']])
        self.assertEqual(tables['SSH']['rows'][0]['cells'], [['22']])
        self.assertNotIn('OSPF', tables)  # nothing but the areas, which have a table
        self.assertEqual(model['rest'], [])


class NoZones(unittest.TestCase):
    def test_empty(self):
        self.assertEqual([z['name'] for z in build({})['zones']], [ROUTER])

    def test_rules_and_interfaces_are_shown(self):
        model = build(config('interfaces ethernet eth0 address dhcp', 'interfaces ethernet eth0 description Uplink',
                             'interfaces ethernet eth1 address 192.0.2.1/24',
                             'nat source rule 10 outbound-interface name eth0',
                             'nat source rule 10 translation address masquerade',
                             'firewall ipv4 forward filter rule 10 action drop',
                             'firewall ipv4 forward filter rule 10 inbound-interface name eth0',
                             'firewall ipv4 name UNUSED rule 5 action drop'))
        self.assertEqual([(z['name'], z['description'], z['internet'], z['real']) for z in model['zones']],
                         [('eth1', '', False, False), ('eth0', 'Uplink', True, False), (ROUTER, '', False, False)])
        rulesets = model['access']['ipv4']['rulesets']
        self.assertEqual({n: s['used'] for n, s in rulesets.items()}, {'UNUSED': False, 'forward filter': True})
        self.assertEqual({(c['from'], c['to']): c['kind'] for c in model['access']['ipv4']['cells']}['eth0', 'eth1'], 'none')
        self.assertEqual({n['zone'] for n in model['networks']}, {''})

    def test_row_named_after_a_group_lists_the_interfaces(self):
        found = build(load_file('examples/no-zones.set'))['zones'][0]
        self.assertEqual((found['name'], found['description']), ('INSIDE', 'eth1, eth2'))


class CleanUp(unittest.TestCase):
    def test_unused_groups(self):
        model = build(config(ZONES, """
            firewall group address-group USED address 192.0.2.5
            firewall group address-group NOT address 192.0.2.6
            firewall group address-group INNER address 192.0.2.7
            firewall group address-group NESTED include INNER
            firewall group interface-group IN interface eth1
            firewall group network-group NAT network 192.0.2.0/24
            firewall group port-group NOBODY port 80
            firewall ipv4 name A rule 10 source group address-group !NOT
            firewall ipv4 name A rule 20 source group address-group USED
            firewall ipv4 forward filter rule 10 inbound-interface group IN
            nat source rule 10 source group network-group NAT"""))
        self.assertEqual(model['unused_groups'], ['NESTED', 'NOBODY'])

    def test_port_forwarding_that_is_blocked(self):
        nat = """
            nat source rule 100 outbound-interface name eth0
            nat source rule 100 translation address masquerade
            nat destination rule 10 inbound-interface name eth0
            nat destination rule 10 protocol tcp
            nat destination rule 10 destination port 8080
            nat destination rule 10 translation address 198.51.100.10
            nat destination rule 10 translation port 80"""
        zone = 'firewall zone dmz from wan firewall name IN'
        for port, expected in (('80', []), ('8080', [
                {'number': '10', 'target': '198.51.100.10 port 80', 'decided_by': 'default action of IN'}])):
            with self.subTest(port):
                model = build(config(ZONES, nat, zone, rules('IN', 'default-action drop', '10 action accept',
                                                             '10 protocol tcp', f'10 destination port {port}')))
                self.assertEqual(model['lost_forwards'], expected)
        # The sender is limited, or it is off: nothing to say
        for line in ('source address 203.0.113.9', 'disable'):
            model = build(config(ZONES, nat, f'nat destination rule 10 {line}'))
            self.assertEqual(model['lost_forwards'], [])


if __name__ == '__main__':
    unittest.main()
