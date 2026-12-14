import unittest

from control_review import assess


def series(control=False, minutes=(0, 5, 10)):
    rows = []
    for minute in minutes:
        rows.append(dict(domain='control.example' if control else 'target.example',
                         started_at='2026-12-03T10:%02d:00+00:00' % minute,
                         target_address='1.1.1.1' if control else '8.8.8.8',
                         automatic_route_change=False, egress_distinct=True,
                         observations=[dict(interface='wan', egress_stable=True,
                                            attempts=[{'http_status': 200 if control else 403}]),
                                       dict(interface='vpn', egress_stable=True, attempts=[{'http_status': 200}])]))
    return dict(network_changes=False, automatically_approved=False, error_type=None,
                context_label='home', comparisons=rows)


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.target = series()
        self.control = series(True, (1, 6, 11))
        self.now = '2026-12-03T10:15:00+00:00'

    def state(self):
        result = assess(self.target, [self.control], self.now)
        for key in ('network_changes', 'automatically_approved', 'blocking_confirmed', 'target_route_verified'):
            self.assertFalse(result[key])
        return result['state']

    def test_denial_transport_and_recovery(self):
        self.assertEqual(self.state(), 'http_policy_review')
        for row in self.target['comparisons']:
            row['observations'][0]['attempts'] = [{'error': 'TimeoutError'}]
        self.assertEqual(self.state(), 'transport_review')
        row['observations'][0]['attempts'] = [{'http_status': 200}]
        self.assertEqual(self.state(), 'first_interface_responded')

    def test_outage_and_missing_round(self):
        for side in (0, 1):
            self.control = series(True)
            self.control['comparisons'][1]['observations'][side]['attempts'] = [{'error': 'TimeoutError'}]
            self.assertEqual(self.state(), 'control_unhealthy')
        self.control = series(True, (0, 2, 10))
        self.assertEqual(self.state(), 'missing_paired_controls')
        self.control = series(True, (0, 5, 10, 16))
        self.assertEqual(self.state(), 'invalid_control_time')

    def test_reject_incompatible(self):
        for key, value in [('context_label', 'office'), ('error_type', 'timeout'), ('automatically_approved', True)]:
            with self.assertRaises(ValueError):
                assess(self.target, [dict(self.control, **{key: value})], self.now)
        with self.assertRaises(ValueError):
            assess(self.target, [self.control, self.control], self.now)
        for row in self.control['comparisons']:
            row['target_address'] = '8.8.8.2'
        with self.assertRaises(ValueError):
            self.state()

    def test_only_three_spaced_target_samples(self):
        for minutes in [(0, 5), (0, 4, 10)]:
            self.target = series(minutes=minutes)
            self.assertEqual(self.state(), 'insufficient_target_evidence')

    def test_shared_and_games(self):
        for name in ('media.cloudfront.net', 'login.xboxlive.com'):
            for row in self.target['comparisons']:
                row['domain'] = name
            self.assertEqual(self.state(), 'sensitive_scope_review')


class StrictPreviewTests(unittest.TestCase):
    def setUp(self):
        self.target = dict(series(), control_series=series(True))
        self.now = '2026-12-03T10:15:00+00:00'
        for row in self.target['comparisons']:
            row['observations'][0]['attempts'] = [{'error': 'ConnectionResetError'}]

    def check(self, domain='target.example', label='home', first='wan', second='vpn'):
        from control_review import review_candidate
        return review_candidate(self.target, domain, label, first, second, self.now)

    def test_strict_context_and_time(self):
        self.assertFalse(self.check()['automatically_approved'])
        for options in (dict(domain='other.example'), dict(label='office'), dict(first='vpn', second='wan')):
            with self.assertRaises(ValueError):
                self.check(**options)
        self.now = '2026-12-03T10:20:01+00:00'
        with self.assertRaises(ValueError):
            self.check()

    def test_http_and_unhealthy_control_suppress_proposal(self):
        self.target['control_series']['comparisons'][1]['observations'][0]['attempts'] = [{'http_status': 429}]
        with self.assertRaises(ValueError):
            self.check()
        self.target = dict(series(), control_series=series(True))
        with self.assertRaises(ValueError):
            self.check()
