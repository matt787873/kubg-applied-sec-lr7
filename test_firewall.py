import unittest

from firewall import Rule, RuleSet


class Rules(unittest.TestCase):
    def test_live_rules(self):
        table = RuleSet()
        endpoint = ('127.0.0.1', '127.0.0.1', 33333, 8000, 'TCP')
        self.assertEqual(table.decide(*endpoint), ('allow', 0))
        values = dict(priority=10, dst_port=8000, dst_ip_cidr='127.0.0.1/32')
        rid = table.add(Rule(**values))['id']
        self.assertEqual(table.decide(*endpoint), ('deny', rid))
        self.assertEqual(table.decide(*endpoint, 'out'), ('allow', 0))
        outbound = table.add(Rule(direction='out', **values))['id']
        self.assertEqual(table.decide(*endpoint, 'out'), ('deny', outbound))
        self.assertEqual(table.add(Rule(**values))['warning'], 'duplicate_rule')
        self.assertEqual(table.add(Rule(10, action='allow', dst_ip_cidr='127.0.0.0/8'))['warning'],
                         'conflict_same_priority')
        self.assertEqual(table.decide(*endpoint[:-1], 'UDP'), ('allow', 0))
        table.update(rid, False)
        self.assertEqual(table.decide(*endpoint), ('allow', 0))
        table.update(rid, True)
        table.remove(rid)
        self.assertEqual(table.decide(*endpoint), ('allow', 0))
