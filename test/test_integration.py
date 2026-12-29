"""The parts of test/integration that need no virtual machine"""
import contextlib
import io
import tempfile
import unittest

from test.fake_router import router
from test.integration import lab
from vyfocus.model import build
from vyfocus.status import collect
from vyfocus.store import Routers


class Lab(unittest.TestCase):
    def test_expectations(self):
        for name in lab.LABS:
            found = {(p['source'], p['target'], p['protocol'], p['port']): p['expected'] for p in lab.probes(name)}
            blocked = lab.LABS[name]['blocked']
            self.assertEqual(found[blocked['source'], blocked['target'], 'tcp', 445], 'drop')
            self.assertGreater(len(found), 200)
        home = {(p['source'], p['target'], p['protocol'], p['port']): p['expected'] for p in lab.probes('home')}
        self.assertEqual(home['192.0.2.80', '192.0.2.10', 'tcp', 445], 'accept')
        self.assertEqual(home['192.0.2.90', '203.0.113.50', 'tcp', 80], 'reject')
        self.assertEqual(home['203.0.113.50', '192.0.2.70', 'tcp', 443], 'accept')  # port forwarding, whatever the address

    def test_judge(self):
        tree = lab.tree('home')
        status = collect(router(build(tree)))
        results = {'refused': [], 'status': status, 'probes': [{**p, 'got': p['expected']} for p in lab.probes('home')]}
        results['probes'][0]['got'] = 'x'
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            routers = Routers(folder)
            self.assertEqual(len(lab.judge('home', results, None, 0)), 1)
            routers.add('gateway', tree)
            routers.get('gateway').set_status(status)
            found = '\n'.join(lab.judge('home', results, routers.get('gateway'), status['uptime']))
        self.assertIn('VyOS does x', found)
        self.assertIn('so does a later change', found)
        self.assertNotIn('arrives as it was entered', found)
        self.assertNotIn('status, rules', found)


if __name__ == '__main__':
    unittest.main()
