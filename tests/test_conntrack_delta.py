import unittest
from unittest.mock import patch
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from conntrack_delta import compare, sample_live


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
        self.assertEqual(result['matched_flows']['wan'], 1)
        self.assertEqual((result['new_flows'], result['ended_flows'], result['counter_decreases']), (1, 1, 1))
        self.assertNotIn('192.168.1.75', str(result))

    def test_duplicate_flow_is_excluded_and_interval_checked(self):
        line = flow(1234, 100)
        result = compare([line, line], [flow(1234, 1000)], '192.168.1.75', {'wan': '100.64.8.15'}, 10)
        self.assertEqual(result['matched_reply_bytes']['wan'], 0)
        self.assertEqual(result['matched_flows']['wan'], 0)
        self.assertGreater(result['malformed_lines'][0], 0)
        for seconds in (0, -1, float('nan'), 601):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                compare([], [], '192.168.1.75', {'wan': '100.64.8.15'}, seconds)

    def test_live_sample_uses_elapsed_clock_and_keeps_raw_data_out_of_result(self):
        now = [0.0]
        with patch('conntrack_delta.read_bounded_file', side_effect=[flow(1234, 100).encode(), flow(1234, 1100).encode()]):
            result = sample_live('192.168.1.75', {'wan': '100.64.8.15'}, 10,
                                 clock=lambda: now[0], sleep=lambda seconds: now.__setitem__(0, now[0] + seconds))
        self.assertEqual(result['interval_source'], 'monotonic_clock_between_reads')
        self.assertEqual(result['matched_reply_bits_per_second']['wan'], 800)
        self.assertNotIn('192.168.1.75', str(result))
        with self.assertRaises(ValueError):
            sample_live('192.168.1.75', {'wan': '100.64.8.15'}, 0)

    def test_cli_writes_new_summary_without_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second, output = root / 'first', root / 'second', root / 'summary.json'
            first.write_text(flow(1234, 100), encoding='utf-8')
            second.write_text(flow(1234, 1100), encoding='utf-8')
            args = [sys.executable, 'conntrack_delta.py', str(first), str(second), '--client', '192.168.1.75',
                    '--interface-ip', 'wan=100.64.8.15', '--seconds', '10', '--out', str(output)]
            subprocess.run(args, check=True, capture_output=True)
            saved = output.read_bytes()
            self.assertEqual(json.loads(saved)['matched_reply_bits_per_second']['wan'], 800)
            self.assertNotEqual(subprocess.run(args, capture_output=True).returncode, 0)
            self.assertEqual(output.read_bytes(), saved)


if __name__ == '__main__':
    unittest.main()
