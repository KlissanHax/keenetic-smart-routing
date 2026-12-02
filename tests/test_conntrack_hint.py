import json
import unittest

from conntrack_hint import summarize


def flow(client='192.168.1.97', target='8.8.8.8', translated='100.64.0.2', reply_bytes='1234'):
    return ('ipv4 2 tcp 6 120 ESTABLISHED src=%s dst=%s sport=12345 dport=443 packets=4 bytes=300 '
            'src=%s dst=%s sport=443 dport=54321 packets=7 bytes=%s mark=0' %
            (client, target, target, translated, reply_bytes))


class ConntrackHintTests(unittest.TestCase):
    def test_only_selected_flow_counts_and_result_contains_no_addresses(self):
        result = summarize([flow(), flow(client='192.168.1.3'), flow(target='9.9.9.9')],
                           '192.168.1.97', '8.8.8.8', {'vpn': '100.64.0.2', 'wan': '100.64.0.3'})
        self.assertEqual(result['matched_by_translation']['vpn'], {'flows': 1, 'reply_bytes_lifetime': 1234})
        self.assertEqual(result['matched_by_translation']['wan']['flows'], 0)
        self.assertFalse(result['actual_egress_verified'])
        self.assertNotIn('192.168.1.97', json.dumps(result))
        self.assertNotIn('8.8.8.8', json.dumps(result))

    def test_ambiguous_unmatched_and_malformed_are_not_attributed(self):
        result = summarize([flow(), flow(translated='100.64.0.9'), flow(reply_bytes='bad')],
                           '192.168.1.97', '8.8.8.8', {'one': '100.64.0.2', 'two': '100.64.0.2'})
        self.assertEqual((result['ambiguous_flows'], result['unmatched_flows'], result['malformed_entries']), (1, 1, 1))
        self.assertEqual(result['matched_by_translation']['one']['flows'], 0)

    def test_bad_addresses_and_labels_are_rejected(self):
        for labels in ({'../bad': '100.64.0.2'}, {'192.168.1.97': '100.64.0.2'}, {'wan': 'not-an-ip'}, {}):
            with self.subTest(labels=labels), self.assertRaises(ValueError):
                summarize([], '192.168.1.97', '8.8.8.8', labels)
        with self.assertRaises(ValueError):
            summarize([], '::1', '8.8.8.8', {'wan': '100.64.0.2'})

    def test_long_lines_are_counted_as_malformed_without_attribution(self):
        result = summarize([flow() + ' x' * 5000], '192.168.1.97', '8.8.8.8', {'vpn': '100.64.0.2'})
        self.assertEqual(result['malformed_entries'], 1)
        self.assertEqual(result['matched_by_translation']['vpn']['flows'], 0)
