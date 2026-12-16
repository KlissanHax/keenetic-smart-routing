import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from inventory_diff import dns_configuration_revision
import persistence_check as pc


def snapshot(entries):
    return dict(groups=[dict(name='vpn', entries=entries, excluded_entries=[],
                             routes=[dict(interface='wg')])], network_changes=False)


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.marker = self.root / 'baseline.json'
        self.current = snapshot(['private.example'])
        for name, value in (('_boot', b'private boot id'), ('stable_inventory', self.current), ('compare','match')):
            stub = patch.object(pc, name, return_value=value)
            self.addCleanup(stub.stop)
            setattr(self, name, stub.start())

    def record(self, **kw):
        self.marker.write_text(json.dumps(pc.capture(**kw)))

    def test_equal_requires_a_new_boot_and_exact_revision(self):
        self.record()
        result = pc.check(self.marker)
        self.assertEqual(result['result'], 'same_boot')
        self.assertFalse(result['boot_changed'])
        self._boot.return_value = b'second session'
        result = pc.check(self.marker)
        self.assertEqual(result['result'],'dns_match_after_boot_change')
        self.assertFalse(result['network_changes'])
        self.assertFalse(result['actual_route_verified'])
        self.stable_inventory.return_value = snapshot(['other.example'])
        self.assertEqual(pc.check(self.marker)['result'], 'dns_changed')

    def test_non_list_drift_does_not_count_as_success(self):
        self.compare.return_value = 'different'
        self.record()
        self._boot.return_value = b'changed'
        self.assertEqual(pc.check(self.marker)['result'], 'pending_changes')
        self.compare.return_value = 'match'
        self.assertEqual(pc.check(self.marker)['result'], 'baseline_differed')
        for reason in ('unstable','unavailable'):
            self.compare.return_value = reason
            with self.assertRaises(ValueError):
                pc.check(self.marker)

    def test_rejects_reboot_during_read_and_changed_inventory(self):
        self._boot.side_effect = [b'first', b'second']
        with self.assertRaises(ValueError):
            pc.capture()
        self._boot.side_effect = None
        self.stable_inventory.side_effect = [self.current,self.current,snapshot([])]
        with self.assertRaises(ValueError):
            pc.capture()

    def test_verify_both_receipt_kinds(self):
        backup = self.root / 'before.json'
        result = self.root / 'result.json'
        for removal in (False, True):
            before, after = snapshot([]), self.current
            if removal:
                before, after = after, before
            self.stable_inventory.return_value = after
            backup.write_text(json.dumps(before))
            receipt = dict(kind='manual-remove-v1' if removal else 'manual-add-v1', group='vpn',
                           interface='wg',domain='private.example',before=dns_configuration_revision(before),
                           after=dns_configuration_revision(after))
            data = dict(status='saved_dns_fields_match', saved_state_verified=True,
                        network_changes=True, actual_route_verified=False, verified_revision=receipt['after'])
            data['removal_receipt' if removal else 'receipt'] = receipt
            result.write_text(json.dumps(data))
            operation = (backup, result, removal)
            self.record(operation=operation)
            with self.assertRaises(ValueError):
                pc.check(self.marker)
            self.assertTrue(pc.check(self.marker, operation=operation)['receipt_checked'])
            self.stable_inventory.return_value = snapshot(['unrelated.example'])
            with self.assertRaises(ValueError):
                pc.check(self.marker, operation=operation)

    def test_marker_and_output_do_not_contain_names_or_id(self):
        with patch('sys.argv',['tool','--record',str(self.marker)]), patch('sys.stdout',io.StringIO()) as out:
            self.assertEqual(pc.main(),0)
            self.assertNotIn('boot_tag',out.getvalue())
            text = self.marker.read_text()
            self.assertNotIn('private',text + out.getvalue())
            with patch('sys.stderr',io.StringIO()), self.assertRaises(SystemExit):
                pc.main()
            self.assertEqual(text,self.marker.read_text())
            self.marker.write_text(text[:-2] + ',"version":1}')
            with self.assertRaises(ValueError):
                pc.read_marker(self.marker)

    def test_changed_marker_rejected_during_read(self):
        self.record()
        def mutate():
            self.marker.write_text('{}')
            return 'match'
        self.compare.side_effect = mutate
        with self.assertRaises(ValueError):
            pc.check(self.marker)
