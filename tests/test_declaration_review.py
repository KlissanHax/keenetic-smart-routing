from copy import deepcopy
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from declaration_review import main, reconcile
from inventory_diff import dns_configuration_revision


def snapshot(minute, source='rc', added=False):
    return {'created_at': '2026-12-01T10:%02d:00+00:00' % minute, 'network_changes': False,
            'source_commands': ['show ' + source + ' object-group fqdn', 'show ' + source + ' dns-proxy route'],
            'groups': [{'name': 'scanner', 'entries': ['keep.example'] + (['new.example'] if added else []),
                        'excluded_entries': [], 'routes': [{'interface': 'WG'}]}]}


class DeclarationTests(unittest.TestCase):
    def setUp(self):
        manifest = dict(version=1, group='scanner', interface='WG', entries=['keep.example'])
        prior, backup = snapshot(1), snapshot(2)
        current, saved = snapshot(3, added=True), snapshot(4, 'sc', True)
        receipt = dict(kind='manual-add-v1', group='scanner', interface='WG', domain='new.example',
                       before=dns_configuration_revision(backup), after=dns_configuration_revision(current))
        self.inputs = dict(manifest=manifest, prior=prior, backup=backup, receipt=receipt, current=current, saved=saved)

    def test_only_the_receipted_change(self):
        original = deepcopy(self.inputs)
        updated = reconcile(**self.inputs)
        self.assertEqual(updated['entries'], ['keep.example', 'new.example'])
        self.assertEqual(self.inputs, original)
        for key in ('prior', 'backup', 'current', 'saved'):
            invalid = deepcopy(self.inputs)
            invalid[key]['groups'][0]['entries'].append('other.example')
            with self.assertRaises(ValueError):
                reconcile(**invalid)

    def test_reject_stale_wrong_source_and_unrelated_manifest(self):
        for key, value in [('prior', snapshot(2)), ('saved', snapshot(4, 'rc', True)),
                           ('current', snapshot(1, added=True)),
                           ('receipt', dict(self.inputs['receipt'], after='0' * 64)),
                           ('manifest', dict(self.inputs['manifest'], entries=[]))]:
            with self.assertRaises(ValueError):
                reconcile(**dict(self.inputs, **{key: value}))

    def test_cli_writes_new_local_file_only(self):
        with tempfile.TemporaryDirectory() as work, patch('subprocess.Popen', side_effect=AssertionError):
            data = self.inputs.copy()
            data['result'] = dict(receipt=data.pop('receipt'), status='saved_dns_fields_match',
                                  saved_state_verified=True, network_changes=True, actual_route_verified=False)
            args = ['declaration_review.py']
            for key, value in data.items():
                path = Path(work) / key
                path.write_text(json.dumps(value))
                args += ['--' + key, str(path)]
            out = Path(work) / 'new'
            with patch.object(sys, 'argv', args), redirect_stdout(StringIO()) as output:
                main()
            self.assertFalse(json.loads(output.getvalue())['new_declaration_saved'])
            self.assertFalse(out.exists())
            with patch.object(sys, 'argv', args + ['--out', str(out)]), redirect_stdout(StringIO()):
                main()
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                    main()
            self.assertEqual(json.loads(out.read_bytes()), reconcile(**self.inputs))
