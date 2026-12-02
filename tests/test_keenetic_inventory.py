import unittest

from keenetic_inventory import inventory, stable_inventory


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
