import json
import unittest

from vyfocus.config import ConfigError, load, set_lines

BOOT = '''
/* a comment */
firewall {
    ipv4 {
        name A-B {
            default-action "drop"
            rule 10 {
                description "a \\"quoted\\" { brace } // text"
                state "established"
                state "related"
            }
        }
    }
    zone local {
        local-zone
    }
}
service {
    ntp {
        server a.example {
        }
        server b.example {
            prefer
        }
    }
}

// Warning: Do not remove the following line.
// vyos-config-version: "bgp@6:firewall@20"
'''
JSON = json.dumps({
    'firewall': {'ipv4': {'name': {'A-B': {'default-action': 'drop', 'rule': {'10': {
        'description': 'a "quoted" { brace } // text', 'state': ['established', 'related']}}}}},
        'zone': {'local': {'local-zone': {}}}},
    'service': {'ntp': {'server': {'a.example': {}, 'b.example': {'prefer': {}}}}}})
SET = '''
set firewall ipv4 name A-B default-action 'drop'
set firewall ipv4 name A-B rule 10 description 'a "quoted" { brace } // text'
set firewall ipv4 name A-B rule 10 state 'established'
set firewall ipv4 name A-B rule 10 state 'related'
set firewall zone local local-zone
set service ntp server a.example
set service ntp server b.example prefer
'''


class Formats(unittest.TestCase):
    def test_same_tree_from_all_formats(self):
        self.assertEqual(load(BOOT), load(JSON))
        self.assertEqual(load(SET), load(JSON))

    def test_set_lines_roundtrip(self):
        tree = load(SET)
        self.assertEqual(load('\n'.join('set ' + line for line in set_lines(tree))), tree)

    def test_api_answer(self):
        self.assertEqual(load('{"success": true, "data": {"nat": {}}, "error": null}'), {'nat': {}})

    def test_errors_never_quote_the_config(self):
        for text in ("set a b\nset password 'hunter2", 'set a b\nhunter2 x', '{"a": hunter2}',
                     'a {\n b hunter2 c d\n}', 'a {\n password hunter2', 'a }\n hunter2', 'a "hunter2', '', '{}'):
            with self.subTest(text), self.assertRaises(ConfigError) as e:
                load(text)
            self.assertNotIn('hunter2', str(e.exception))


class Secrets(unittest.TestCase):
    KEY = 'c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U='

    def check(self, *lines):
        """No line keeps the word hunter2"""
        for line in lines:
            with self.subTest(line):
                out = '\n'.join(set_lines(load('set ' + line)))
                self.assertNotIn('hunter2', out)
                self.assertNotIn(self.KEY, out)
                self.assertIn('(removed', out)

    def test_by_name(self):
        self.check(
            'interfaces wireguard wg0 private-key hunter2',
            'interfaces wireguard wg0 peer a preshared-key hunter2',
            'interfaces openvpn vtun0 authentication password hunter2',
            'interfaces wireless wlan0 security wpa passphrase hunter2',
            'interfaces macsec macsec0 security mka cak hunter2',
            'system login user a authentication encrypted-password hunter2',
            'system login user a authentication plaintext-password hunter2',
            'system login user a authentication otp key hunter2',
            'system login radius server 192.0.2.1 key hunter2',
            'service https api keys id a key hunter2',
            'service dns dynamic name a password hunter2',
            'service dhcp-server dynamic-dns-update tsig-key a secret hunter2',
            'service snmp community hunter2',
            'service snmp community hunter2 authorization ro',
            'service snmp trap-target 192.0.2.1 community hunter2',
            'service snmp v3 user a auth plaintext-password hunter2',
            'service monitoring telegraf influxdb authentication token hunter2',
            'service event-handler event a script environment b value hunter2',
            'container name a environment B value hunter2',
            'vpn ipsec authentication psk a secret hunter2',
            'vpn ipsec authentication ppk a secret hunter2',
            'protocols bgp neighbor 192.0.2.1 password hunter2',
            'protocols ospf interface eth0 authentication md5 key-id 1 md5-key hunter2',
            'protocols nhrp tunnel tun0 authentication-key hunter2',
            'high-availability vrrp group a authentication password hunter2',
            'pki certificate a private key hunter2',
            'pki openvpn shared-secret a key hunter2',
            'firewall global-options geoip maxmind-license-key hunter2')

    def test_by_shape(self):
        self.check(
            f'some new setting {self.KEY}',
            "some new setting '$6$abc$hunter2'",
            f'pki ca a certificate {"hunter2x" * 20}',
            'system config-management commit-archive location scp://user:hunter2@host.example/x',
            "firewall group remote-group a url 'https://host.example/list?token=hunter2'")

    def test_kept(self):
        for line in (f'interfaces wireguard wg0 peer a public-key {self.KEY}',
                     'service ssh disable-password-authentication',
                     'firewall zone password member interface eth0',
                     'firewall group address-group KEY address 192.0.2.1',
                     'service dhcp-server shared-network-name a subnet 192.0.2.0/24 static-mapping token '
                     'ip-address 192.0.2.5'):
            self.assertEqual(set_lines(load('set ' + line)), [line])


if __name__ == '__main__':
    unittest.main()
