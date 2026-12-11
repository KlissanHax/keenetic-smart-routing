import copy
import unittest

from dns_overlap import compare


def report(domain, addresses):
    return {'domain': domain, 'question_type': 'A', 'created_at': '2026-12-12T10:00:00+00:00',
            'network_changes': False, 'automatic_route_change': False, 'results': [
                {'resolver': '192.168.1.1', 'result': {'rcode': 0, 'truncated': False, 'addresses': addresses}},
                {'resolver': '8.8.8.8', 'result': {'rcode': 0, 'truncated': False, 'addresses': []}}]}


class DnsOverlapTests(unittest.TestCase):
    def test_same_resolver_and_shared_address_including_ru(self):
        result = compare(report('example.ru', ['1.1.1.1', '8.8.8.8']),
                         report('example.com', ['8.8.8.8']), '192.168.1.1')
        self.assertEqual(result['shared_addresses'], ['8.8.8.8'])
        self.assertFalse(result['network_changes'])

    def test_invalid_or_incomplete_answers_are_not_compared(self):
        first = report('first.example', ['1.1.1.1'])
        second = report('second.example', ['1.1.1.1'])
        for mutation in ('truncated', 'missing', 'wrong_family', 'same_name'):
            changed = copy.deepcopy(second)
            if mutation == 'truncated':
                changed['results'][0]['result']['truncated'] = True
            elif mutation == 'missing':
                del changed['results'][0]['result']
            elif mutation == 'wrong_family':
                changed['results'][0]['result']['addresses'] = ['::1']
            else:
                changed['domain'] = first['domain']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                compare(first, changed, '192.168.1.1')


if __name__ == '__main__':
    unittest.main()
