import unittest

from rule_review import review


def snapshot():
    return {'network_changes': False, 'groups': [{'name': 'g',
            'entries': ['example.com', 'abc.test.com', 'notexample.com'],
            'excluded_entries': ['safe.example.com'], 'routes': [{'interface': 'Wireguard0'}]}]}


class RuleReviewTests(unittest.TestCase):
    def test_parent_and_related_exclusion(self):
        overlap = review(snapshot(), ['example.com'])['candidates'][0]['overlaps'][0]
        self.assertEqual(overlap['configured_parents'], ['example.com'])
        self.assertEqual(overlap['related_exclusions'], ['safe.example.com'])
        self.assertEqual(overlap['routes'], [{'interface': 'Wireguard0'}])

    def test_parent_child_and_suffix_boundaries(self):
        findings = review(snapshot(), ['foo.example.com', 'test.com', 'ample.com'])['candidates']
        self.assertEqual(findings[0]['overlaps'][0]['configured_parents'], ['example.com'])
        self.assertEqual(findings[1]['overlaps'][0]['configured_children'], ['abc.test.com'])
        self.assertIn('example.com', findings[2]['overlaps'][0]['possible_raw_suffix_collisions'])

    def test_raw_suffix_warning_does_not_claim_router_matching(self):
        overlap = review(snapshot(), ['example.com'])['candidates'][0]['overlaps'][0]
        self.assertEqual(overlap['possible_raw_suffix_collisions'], ['notexample.com'])
        self.assertEqual(overlap['configured_parents'], ['example.com'])

    def test_ru_and_duplicates_refused(self):
        for names in (['site.ru'], ['example.com', 'EXAMPLE.COM'], []):
            with self.subTest(names=names):
                with self.assertRaises(ValueError):
                    review(snapshot(), names)
