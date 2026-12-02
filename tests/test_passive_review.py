import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from passive_review import prepare
from export_selection import make_selection


def queue():
    return {'passive_dns_observations': [
        {'domain': 'example.com', 'replies': {'A NXDOMAIN': 1}},
        {'domain': 'other.example', 'replies': {'A SERVFAIL': 2}},
        {'domain': 'example.ru', 'replies': {'A NXDOMAIN': 1}}]}


class PassiveReviewTests(unittest.TestCase):
    def test_explicit_selection_is_minimal_and_not_a_network_action(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = prepare(queue(), ['example.com'])
        self.assertFalse(result['network_changes'])
        self.assertFalse(result['automatically_approved'])
        self.assertEqual(make_selection(result, ['example.com']), ['example.com'])
        self.assertNotIn('other.example', json.dumps(result))

    def test_ru_unobserved_and_duplicates_are_rejected(self):
        for selected in (['example.ru'], ['missing.example'], ['example.com', 'example.com'], []):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                prepare(queue(), selected)

    def test_cli_writes_new_file_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, output = root / 'source.json', root / 'selected.json'
            source.write_text(json.dumps(queue()), encoding='utf-8')
            args = [sys.executable, 'passive_review.py', str(source), 'example.com', '--out', str(output)]
            first = subprocess.run(args, capture_output=True)
            self.assertEqual(first.returncode, 0, first.stderr.decode(errors='replace'))
            saved = output.read_bytes()
            second = subprocess.run(args, capture_output=True)
            self.assertNotEqual(second.returncode, 0)
            self.assertEqual(output.read_bytes(), saved)
