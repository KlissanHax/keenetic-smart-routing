import unittest
import json
import sys
import tempfile
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from keenetic_inventory import compare_saved_running, inventory, main, stable_inventory


GROUPS = '''
config, name = fqdn:
 name: vpn-list
config, name = description, final = yes:
 description: private description
config, name = include:
 address: example.com
config, name = include:
 address: ExAMPLE.RU.
config, name = exclude:
 address: exclude.example.com
'''
ROUTES = '''
config, name = route:
 group: vpn-list
 interface: Wireguard0
 auto: yes
 index: some-id
 comment:
'''


class InventoryTests(unittest.TestCase):
    def test_cli_writes_new_private_snapshot_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            args = ['keenetic_inventory.py', '--running', '--out', str(path)]
            def read(command):
                return GROUPS if command.endswith('object-group fqdn') else ROUTES
            with patch.object(sys, 'argv', args), patch('keenetic_inventory.read_command', side_effect=read) as command, \
                 redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                main()
                data = json.loads(path.read_text(encoding='utf-8'))
                self.assertEqual(data['source_commands'][0], 'show rc object-group fqdn')
                with self.assertRaises(SystemExit):
                    main()
                self.assertEqual(command.call_count, 2)
                self.assertEqual(json.loads(path.read_text(encoding='utf-8')), data)

    def test_running_and_saved_comparison_returns_only_counts(self):
        calls = []
        def read(command):
            calls.append(command)
            return GROUPS if command.endswith('object-group fqdn') else ROUTES
        result = compare_saved_running(read)
        self.assertTrue(result['saved_and_running_dns_match'])
        self.assertEqual(len(calls), 8)
        self.assertEqual(sum('show rc ' in command for command in calls), 4)
        self.assertNotIn('example.com', str(result))
        self.assertNotIn('vpn-list', str(result))
        self.assertFalse(result['actual_route_verified'])
        self.assertFalse(result['route_order_verified'])
        self.assertFalse(result['descriptions_and_indices_verified'])
        self.assertFalse(result['network_changes'])

    def test_running_difference_or_inconsistent_read_never_reports_match(self):
        def changed(command):
            data = GROUPS if command.endswith('object-group fqdn') else ROUTES
            return data.replace('example.com', 'other.example') if command.startswith('show rc ') else data
        self.assertFalse(compare_saved_running(changed)['saved_and_running_dns_match'])
        values = iter([GROUPS, ROUTES, GROUPS, ROUTES, GROUPS, ROUTES,
                       GROUPS.replace('example.com', 'changed.example'), ROUTES])
        with self.assertRaises(ValueError):
            compare_saved_running(lambda _: next(values))

    def test_comparison_does_not_claim_to_verify_route_indices(self):
        def read(command):
            if command.endswith('object-group fqdn'):
                return GROUPS
            return ROUTES.replace('index: some-id', 'index: another-id') if command.startswith('show rc ') else ROUTES
        result = compare_saved_running(read)
        self.assertTrue(result['saved_and_running_dns_match'])
        self.assertFalse(result['descriptions_and_indices_verified'])
        self.assertFalse(result['route_order_verified'])

    def test_running_source_is_explicit_and_unknown_source_rejected(self):
        result = inventory(GROUPS, ROUTES, 'rc')
        self.assertEqual(result['source_commands'], ['show rc object-group fqdn', 'show rc dns-proxy route'])
        self.assertFalse(result['live_state_verified'])
        with self.assertRaises(ValueError):
            stable_inventory(lambda _: '', source='other')

    def test_stable_inventory_requires_two_equivalent_reads(self):
        outputs = iter([GROUPS, ROUTES, GROUPS, ROUTES])
        result = stable_inventory(lambda _: next(outputs))
        self.assertEqual(result['stability_check'], 'two_equal_reads_not_atomic')
        self.assertFalse(result['network_changes'])
        self.assertFalse(result['live_state_verified'])
        self.assertEqual(result['source_commands'], ['show sc object-group fqdn', 'show sc dns-proxy route'])

    def test_stable_inventory_rejects_concurrent_changes(self):
        outputs = iter([GROUPS, ROUTES, GROUPS.replace('example.com', 'other.example'), ROUTES])
        with self.assertRaises(ValueError):
            stable_inventory(lambda _: next(outputs))

    def test_inventory_identifies_ru_without_changing_routes(self):
        result = inventory(GROUPS, ROUTES)
        group = result['groups'][0]
        self.assertEqual(group['ru_entries'], ['example.ru'])
        self.assertEqual(group['excluded_entries'], ['exclude.example.com'])
        self.assertEqual(group['routes'], [{'interface': 'Wireguard0', 'auto': 'yes'}])
        self.assertFalse(result['network_changes'])

    def test_unknown_output_is_never_treated_as_clean(self):
        for groups, routes in [('', ROUTES), (GROUPS, ''),
                               (GROUPS + '\nerror: denied', ROUTES),
                               (GROUPS, ROUTES.replace('vpn-list', 'missing')),
                               (GROUPS, ROUTES + '\n unexplained: yes')]:
            with self.subTest(groups=groups, routes=routes):
                with self.assertRaises(ValueError):
                    inventory(groups, routes)

    def test_duplicate_group_is_rejected(self):
        with self.assertRaises(ValueError):
            inventory(GROUPS + GROUPS, ROUTES)

    def test_ru_com_is_not_ru(self):
        result = inventory(GROUPS.replace('ExAMPLE.RU.', 'example.ru.com'), ROUTES)
        self.assertEqual(result['groups'][0]['ru_entries'], [])

    def test_wrapped_address_is_joined_without_losing_suffix(self):
        wrapped = GROUPS.replace(' address: ExAMPLE.RU.', '                  address: example.\n                           ru')
        self.assertEqual(inventory(wrapped, ROUTES)['groups'][0]['ru_entries'], ['example.ru'])
