import copy
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from inventory_diff import compare, dns_configuration_revision, load_snapshot, read_bounded_file


def sample():
    return {'network_changes': False, 'groups': [{'name': 'g1', 'entries': ['example.com', 'site.ru'],
            'excluded_entries': [], 'routes': [{'interface': 'Wireguard0', 'auto': 'yes'}]}]}


class InventoryDiffTests(unittest.TestCase):
    def test_dns_revision_tracks_configuration_not_timestamps_or_entry_order(self):
        first = sample()
        second = copy.deepcopy(first)
        second['created_at'] = 'another time'
        second['groups'][0]['entries'].reverse()
        self.assertEqual(dns_configuration_revision(first), dns_configuration_revision(second))
        second['groups'][0]['entries'].append('new.example')
        self.assertNotEqual(dns_configuration_revision(first), dns_configuration_revision(second))
        second = copy.deepcopy(first)
        second['groups'][0]['routes'][0]['interface'] = 'Wireguard1'
        self.assertNotEqual(dns_configuration_revision(first), dns_configuration_revision(second))

    def test_snapshot_changed_during_read_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            path.write_text('{"network_changes": false, "groups": []}', encoding='utf-8')
            real = os.fstat
            calls = []
            def fstat(fd):
                result = real(fd)
                calls.append(1)
                if len(calls) == 3:
                    return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino, st_size=result.st_size + 1,
                                           st_mtime_ns=result.st_mtime_ns, st_ctime_ns=result.st_ctime_ns)
                return result
            with patch('inventory_diff.os.fstat', side_effect=fstat), self.assertRaises(ValueError):
                load_snapshot(path)

    def test_bounded_input_rejects_directory_and_oversize_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with self.assertRaises((ValueError, OSError)):
                read_bounded_file(path, 10)
            file = path / 'test'
            file.write_bytes(b'12345')
            self.assertEqual(read_bounded_file(file, 5), b'12345')
            with self.assertRaises(ValueError):
                read_bounded_file(file, 4)

    @unittest.skipUnless(os.name == 'posix', 'POSIX FIFO and symlinks')
    def test_fifo_and_symlink_are_rejected_without_waiting(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            fifo = path / 'fifo'
            os.mkfifo(fifo)
            with self.assertRaises((ValueError, OSError)):
                read_bounded_file(fifo, 10)
            file = path / 'file'
            file.write_text('ok')
            link = path / 'link'
            link.symlink_to(file)
            with self.assertRaises((ValueError, OSError)):
                read_bounded_file(link, 10)
    def test_domain_and_route_changes(self):
        before = sample()
        after = copy.deepcopy(before)
        after['groups'][0]['entries'] = ['example.com', 'new.example']
        after['groups'][0]['routes'][0]['auto'] = 'no'
        result = compare(before, after)
        self.assertFalse(result['network_changes'])
        change = result['changes'][0]
        self.assertEqual(change['entries_added'], ['new.example'])
        self.assertEqual(change['entries_removed'], ['site.ru'])
        self.assertEqual(change['routes_added'], [{'auto': 'no', 'interface': 'Wireguard0'}])
        self.assertEqual(change['routes_removed'], [{'auto': 'yes', 'interface': 'Wireguard0'}])

    def test_unchanged_and_empty_group_addition(self):
        self.assertEqual(compare(sample(), sample())['changes'], [])
        after = sample()
        after['groups'].append({'name': 'empty', 'entries': [], 'excluded_entries': [], 'routes': []})
        self.assertTrue(compare(sample(), after)['changes'][0]['group_added'])

    def test_summary_or_invalid_snapshots_fail_closed(self):
        bad = sample()
        del bad['groups'][0]['entries']
        with self.assertRaises(ValueError):
            compare(sample(), bad)
        bad = sample()
        bad['groups'][0]['entries'].append('example.com')
        with self.assertRaises(ValueError):
            compare(sample(), bad)
        bad = sample()
        bad['groups'][0]['routes'][0]['unknown'] = 'x'
        with self.assertRaises(ValueError):
            compare(sample(), bad)
