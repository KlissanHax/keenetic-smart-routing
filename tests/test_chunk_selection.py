import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from chunk_selection import chunks


class ChunkSelectionTests(unittest.TestCase):
    def setUp(self):
        self.names = ['d%d.example' % n for n in range(601)]
        self.queue = {'candidates': [{'domain': name, 'decision': 'manual_review_only'} for name in self.names]}

    def test_splits_without_changing_order_or_duplicating_names(self):
        result = chunks(self.queue, self.names + [self.names[0]])
        self.assertEqual([len(part) for part in result['parts']], [300, 300, 1])
        self.assertEqual(sum(result['parts'], []), self.names)
        self.assertFalse(result['network_changes'])

    def test_ru_unselected_demo_and_bad_sizes_are_refused(self):
        for names, size in ((self.names + ['site.ru'], 300), (self.names + ['other.example'], 300),
                            (self.names, 301), (self.names, True)):
            with self.subTest(size=size, last=names[-1]), self.assertRaises(ValueError):
                chunks(self.queue, names, size)
        self.queue['demo'] = True
        with self.assertRaises(ValueError):
            chunks(self.queue, self.names)

    def test_cli_reads_names_file_without_creating_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'queue.json').write_text(json.dumps(self.queue), encoding='utf-8')
            (root / 'names.txt').write_text('\n'.join(self.names), encoding='utf-8')
            result = subprocess.run([sys.executable, 'chunk_selection.py', str(root / 'queue.json'),
                                     '--names-file', str(root / 'names.txt')], capture_output=True, check=True)
            self.assertEqual([len(part) for part in json.loads(result.stdout)['parts']], [300, 300, 1])
            part = subprocess.run([sys.executable, 'chunk_selection.py', str(root / 'queue.json'),
                                   '--names-file', str(root / 'names.txt'), '--part', '3'], capture_output=True, check=True)
            self.assertEqual(part.stdout.decode('utf-8').splitlines(), [self.names[-1]])
            self.assertEqual({p.name for p in root.iterdir()}, {'queue.json', 'names.txt'})
