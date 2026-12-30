import unittest

from vyfocus.live import EVERY, Live


def sample(up, received=0, busy=0, packets=0):
    return {'uptime': up, 'interfaces': [{'name': 'eth0', 'received': received, 'sent': 0}], 'processor': {'busy': busy, 'idle': 10 * up},
            'rules': [{'family': 'ipv4', 'ruleset': 'A', 'rule': '10', 'action': 'accept', 'packets': packets, 'bytes': 0},
                      {'family': 'ipv4', 'ruleset': 'A', 'rule': '20', 'action': 'drop', 'packets': 5, 'bytes': 0}]}


class Rates(unittest.TestCase):
    def test_rates(self):
        """By the clock of the router, since the network can be slow"""
        live = Live()
        for now, s in ((1000, sample(100)), (1010.5, sample(110, 1_250_000, 25, 500)), (1012, sample(112, 1_250_000, 45, 512))):
            live.add('a', s, now)
        found = live.show('a', 1013)
        self.assertEqual(found['times'], [1010.5, 1012])
        self.assertEqual(found['interfaces'], {'eth0': {'rx': [1_000_000, 0], 'tx': [0, 0]}})
        self.assertEqual(found['cpu'], 50)
        self.assertEqual([(r['rule'], r['packets']) for r in found['rules']], [('10', 6)])
        self.assertIsNone(live.show('b', 1013))

    def test_only_while_somebody_looks(self):
        live = Live()
        self.assertIsNone(live.add('a', sample(1), 1000))
        live.show('a', 1001)
        self.assertEqual(live.add('a', sample(3), 1002), EVERY)
        self.assertIsNone(live.add('b', sample(3), 1002))
        self.assertIsNone(live.add('a', sample(30), 1030))

    def test_not_every_sample_goes_to_the_disk(self):
        live = Live()
        self.assertEqual([live.due('a', t) for t in (1000, 1001)], [True, True])  # nobody looks
        live.show('a', 1002)
        self.assertEqual([live.due('a', t) for t in (1003, 1005, 1007, 1009, 1011)], [False, False, False, True, False])
        self.assertTrue(live.due('b', 1005))
        self.assertTrue(live.due('a', 1013))  # nobody looks any more

    def test_counters_start_again(self):
        live = Live()
        live.add('a', sample(100, 900, packets=900), 1000)
        live.add('a', sample(110, 10, packets=10), 1010)  # the firewall was loaded, or the interface is a new one
        found = live.show('a', 1011)
        self.assertEqual((found['interfaces']['eth0']['rx'], found['rules']), ([None], []))
        live.add('a', sample(5), 1100)  # the router has restarted
        self.assertIsNone(live.show('a', 1101))

    def test_old_samples(self):
        live = Live()
        live.add('a', sample(100), 1000)
        live.add('a', sample(110), 1010)
        self.assertIsNone(live.show('a', 2000))
        live.add('a', sample(1100), 2000)
        self.assertEqual(len(live.samples['a']), 1)

    def test_without_the_numbers(self):
        """From something else that sends numbers, or an older exporter"""
        live = Live()
        for status in ({}, {'version': 'x'}, {'interfaces': []}, {'uptime': 5}):
            live.add('a', status, 1000)
            self.assertIsNone(live.show('a', 1000))


if __name__ == '__main__':
    unittest.main()
