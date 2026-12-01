import unittest
from unittest.mock import patch

from selection_preview import preview


def queue():
    return {'candidates': [{'domain': 'sub.example.com', 'decision': 'manual_review_only'},
                           {'domain': 'example.ru', 'decision': 'manual_review_only'}]}


def snapshot():
    return {'created_at': 'then', 'network_changes': False,
            'groups': [{'name': 'g', 'entries': ['example.com'], 'excluded_entries': [],
                        'routes': [{'interface': 'Wireguard0'}]}]}


class SelectionPreviewTests(unittest.TestCase):
    def test_preview_identifies_parent_without_network_or_approval(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = preview(queue(), snapshot(), ['sub.example.com'])
        self.assertFalse(result['network_changes'])
        self.assertFalse(result['automatically_approved'])
        self.assertEqual(result['candidates'][0]['overlaps'][0]['configured_parents'], ['example.com'])

    def test_ru_or_non_candidate_is_rejected(self):
        for value in ('example.ru', 'not-in-queue.example'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                preview(queue(), snapshot(), [value])
