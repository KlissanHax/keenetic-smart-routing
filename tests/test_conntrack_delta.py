import unittest

from conntrack_delta import compare


def flow(port, amount, translated='100.64.8.15'):
    return ('ipv4 2 tcp 6 120 ESTABLISHED src=192.168.1.75 dst=1.1.1.1 sport=' + str(port) +
            ' dport=443 packets=4 bytes=400 src=1.1.1.1 dst=' + translated +
            ' sport=443 dport=' + str(port) + ' packets=6 bytes=' + str(amount))


class ConntrackDeltaTests(unittest.TestCase):
    def test_only_matching_flows_contribute_to_rate(self):
        before = [flow(1234, 100), flow(1235, 600), flow(1236, 300)]
        after = [flow(1234, 1100), flow(1235, 200), flow(1237, 900)]
        result = compare(before, after, '192.168.1.75', {'wan': '100.64.8.15'}, 10)
        self.assertEqual(result['matched_reply_bytes']['wan'], 1000)
        self.assertEqual(result['matched_reply_bits_per_second']['wan'], 800)
        self.assertEqual((result['new_flows'], result['ended_flows'], result['counter_decreases']), (1, 1, 1))
        self.assertNotIn('192.168.1.75', str(result))

    def test_duplicate_flow_is_excluded_and_interval_checked(self):
        line = flow(1234, 100)
        result = compare([line, line], [flow(1234, 1000)], '192.168.1.75', {'wan': '100.64.8.15'}, 10)
        self.assertEqual(result['matched_reply_bytes']['wan'], 0)
        self.assertGreater(result['malformed_lines'][0], 0)
        for seconds in (0, -1, float('nan'), 601):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                compare([], [], '192.168.1.75', {'wan': '100.64.8.15'}, seconds)


if __name__ == '__main__':
    unittest.main()
