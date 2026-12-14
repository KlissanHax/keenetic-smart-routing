import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from import_plan import plan


def queue():
    return {'candidates': [{'domain': name, 'decision': 'manual_review_only'}
                           for name in ('example.com', 'child.example.com', 'new.example', 'site.ru')]}


def snapshot():
    return {'created_at': 'then', 'network_changes': False,
            'groups': [{'name': 'vpn', 'entries': ['example.com'], 'excluded_entries': [],
                        'routes': [{'interface': 'Wireguard0'}]}]}


def series(latest_status=403):
    def item(when, status):
        return {'domain': 'new.example', 'target_address': '8.8.8.8', 'started_at': when,
                'automatic_route_change': False, 'egress_distinct': True,
                'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': status}]},
                                 {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': 200}]}]}
    return {'network_changes': False, 'automatically_approved': False, 'error_type': None,
            'review': {'state': 'repeated_difference_manual_review', 'network_changes': False,
                       'automatically_approved': False, 'blocking_confirmed': False,
                       'minimum_gap_seconds': 300, 'max_age_seconds': 3600},
            'comparisons': [item('2026-12-04T10:00:00+00:00', 403),
                            item('2026-12-04T10:05:00+00:00', latest_status)]}


class ImportPlanTests(unittest.TestCase):
    def test_control_context_is_recomputed_and_partial_success_visible(self):
        target = dict(series(), context_label='home')
        reference = dict(series(), context_label='home')
        for row in reference['comparisons']:
            row.update(domain='other.example', target_address='1.1.1.1')
        target.update(control_series=reference, control_review={'state': 'transport_review'})
        source = queue()
        source['candidates'][2]['latest_includes_2xx'] = True
        result = plan(source, snapshot(), 'vpn', ['new.example'], 300, target, '2026-12-04T10:06:00+00:00')
        self.assertEqual(result['confirmation_review']['control_state'], 'insufficient_target_evidence')
        self.assertEqual(result['latest_record_includes_2xx'], ['new.example'])

    def test_possible_network_outage_survives_import_preview(self):
        data = queue()
        data['candidates'][2]['clustered_failure'] = True
        result = plan(data, snapshot(), 'vpn', ['new.example'], 2)
        self.assertEqual(result['possible_network_outage'], ['new.example'])
        self.assertFalse(result['automatically_approved'])

    def test_mixed_result_with_last_2xx_is_visible_but_never_approved(self):
        data = queue()
        data['candidates'][2].update(last_result='http_mixed_results', last_attempt_http_status=200)
        result = plan(data, snapshot(), 'vpn', ['new.example'], 2)
        self.assertEqual(result['mixed_last_attempt_2xx'], ['new.example'])
        self.assertFalse(result['automatically_approved'])
        data['candidates'][2]['last_attempt_http_status'] = True
        self.assertEqual(plan(data, snapshot(), 'vpn', ['new.example'], 2)['mixed_last_attempt_2xx'], [])
    def test_last_log_response_is_flagged_as_history_not_approval(self):
        data = queue()
        data['candidates'][2]['last_result'] = 'responded'
        result = plan(data, snapshot(), 'vpn', ['new.example'], 2)
        self.assertEqual(result['last_log_record_http_response'], ['new.example'])
        self.assertIsNone(result['confirmation_review'])
        self.assertFalse(result['automatically_approved'])
        self.assertEqual(result['log_time_order_unverified'], ['new.example'])

    def test_confirmation_is_recomputed_and_never_approves_a_route(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = plan(queue(), snapshot(), 'vpn', ['new.example'], 2, series(200),
                          now='2026-12-04T10:06:00+00:00')
        review = result['confirmation_review']
        self.assertEqual(review['state'], 'first_interface_root_responded_latest')
        self.assertFalse(review['blocking_confirmed'])
        self.assertFalse(result['automatically_approved'])
        self.assertFalse(result['network_changes'])

    def test_confirmation_expires_and_must_match_selected_domain(self):
        result = plan(queue(), snapshot(), 'vpn', ['new.example'], 2, series(),
                      now='2026-12-04T12:06:00+00:00')
        self.assertEqual(result['confirmation_review']['state'], 'stale_history')
        with self.assertRaises(ValueError):
            plan(queue(), snapshot(), 'vpn', ['example.com'], 2, series(), now='2026-12-04T10:06:00+00:00')
        broken = series()
        broken['error_type'] = 'TimeoutExpired'
        with self.assertRaises(ValueError):
            plan(queue(), snapshot(), 'vpn', ['new.example'], 2, broken, now='2026-12-04T10:06:00+00:00')
        broken = series()
        del broken['error_type']
        with self.assertRaises(ValueError):
            plan(queue(), snapshot(), 'vpn', ['new.example'], 2, broken, now='2026-12-04T10:06:00+00:00')
        broken = series()
        broken['review']['target_route_verified'] = True
        with self.assertRaises(ValueError):
            plan(queue(), snapshot(), 'vpn', ['new.example'], 2, broken, now='2026-12-04T10:06:00+00:00')

    def test_longer_history_keeps_previous_recovery_in_plan(self):
        history = series()
        earlier = json.loads(json.dumps(history['comparisons'][0]))
        earlier['started_at'] = '2026-12-04T09:55:00+00:00'
        earlier['observations'][0]['attempts'][0]['http_status'] = 200
        later = json.loads(json.dumps(history['comparisons'][1]))
        later['started_at'] = '2026-12-04T10:06:00+00:00'
        history['comparisons'] = [earlier] + history['comparisons'] + [later]
        result = plan(queue(), snapshot(), 'vpn', ['new.example'], 2, history,
                      now='2026-12-04T10:07:00+00:00')
        self.assertEqual(result['confirmation_review']['comparison_count'], 4)
        self.assertEqual(result['confirmation_review']['state'], 'inconclusive')

    def test_capacity_conservatively_counts_exclusions(self):
        state = snapshot()
        state['groups'][0]['excluded_entries'] = ['exclude.example.com']
        result = plan(queue(), state, 'vpn', ['new.example'], 2)
        self.assertEqual(result['excluded_entries_not_counted'], 0)
        self.assertEqual(result['excluded_entries_counted'], 1)
        self.assertEqual(result['current_rows'], 2)
        self.assertEqual(result['projected_entries'], 2)
        self.assertEqual(result['projected_rows'], 3)
        self.assertFalse(result['fits_assumed_limit'])
        self.assertTrue(plan(queue(), state, 'vpn', ['new.example'], 3)['fits_assumed_limit'])

    def test_exact_duplicates_and_parent_overlap_are_distinguished(self):
        with patch('socket.socket', side_effect=AssertionError('unexpected network')):
            result = plan(queue(), snapshot(), 'vpn', ['example.com', 'child.example.com'], 2)
        self.assertEqual(result['already_present_exact'], ['example.com'])
        self.assertEqual(result['new_exact_entries'], ['child.example.com'])
        self.assertEqual(result['projected_entries'], 2)
        self.assertTrue(result['fits_assumed_limit'])
        self.assertEqual(result['overlaps'][1]['overlaps'][0]['configured_parents'], ['example.com'])
        self.assertFalse(result['network_changes'])

    def test_limit_is_an_estimate_not_automatic_truncation(self):
        result = plan(queue(), snapshot(), 'vpn', ['new.example'], 1)
        self.assertFalse(result['fits_assumed_limit'])
        self.assertEqual(result['new_exact_entries'], ['new.example'])

    def test_invalid_inputs_and_ru_are_rejected(self):
        for group, names, limit in [('missing', ['new.example'], 10), ('vpn', ['site.ru'], 10),
                                    ('vpn', ['new.example'], 0), ('vpn', ['new.example'], True)]:
            with self.subTest(group=group, names=names, limit=limit), self.assertRaises(ValueError):
                plan(queue(), snapshot(), group, names, limit)

    def test_cli_prints_plan_without_creating_files(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / 'queue.json').write_text(json.dumps(queue()), encoding='utf-8')
            (base / 'snapshot.json').write_text(json.dumps(snapshot()), encoding='utf-8')
            result = subprocess.run([sys.executable, 'import_plan.py', str(base / 'queue.json'),
                                     str(base / 'snapshot.json'), '--group', 'vpn', '--limit', '2',
                                     'new.example'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.assertEqual(json.loads(result.stdout)['projected_entries'], 2)
            self.assertEqual(sorted(p.name for p in base.iterdir()), ['queue.json', 'snapshot.json'])

    def test_cli_loads_series_but_does_not_trust_saved_state(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / 'queue.json').write_text(json.dumps(queue()), encoding='utf-8')
            (base / 'snapshot.json').write_text(json.dumps(snapshot()), encoding='utf-8')
            (base / 'series.json').write_text(json.dumps(series(200)), encoding='utf-8')
            result = subprocess.run([sys.executable, 'import_plan.py', str(base / 'queue.json'),
                                     str(base / 'snapshot.json'), '--group', 'vpn', '--limit', '2',
                                     '--confirmation', str(base / 'series.json'), 'new.example'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            review = json.loads(result.stdout)['confirmation_review']
            self.assertNotEqual(review['state'], 'repeated_difference_manual_review')
            self.assertFalse(review['blocking_confirmed'])
            self.assertEqual(sorted(p.name for p in base.iterdir()), ['queue.json', 'series.json', 'snapshot.json'])

    def test_shared_platform_warnings_distinguish_root_and_subdomain(self):
        data = {'candidates': [{'domain': name, 'decision': 'manual_review_only'}
                               for name in ('cloudfront.net', 'x.cloudfront.net', 'notcloudfront.net')]}
        result = plan(data, snapshot(), 'vpn', ['cloudfront.net', 'x.cloudfront.net', 'notcloudfront.net'], 10)
        self.assertEqual(result['shared_platform_warnings'], [
            {'domain': 'cloudfront.net', 'platform': 'cloudfront.net', 'scope': 'whole_platform'},
            {'domain': 'x.cloudfront.net', 'platform': 'cloudfront.net', 'scope': 'specific_subdomain'}])

    def test_game_domains_are_not_claimed_to_be_login_only(self):
        data = {'candidates': [{'domain': name, 'decision': 'manual_review_only'}
                               for name in ('bungie.net', 'login.bungie.net', 'notbungie.net')]}
        result = plan(data, snapshot(), 'vpn', ['bungie.net', 'login.bungie.net', 'notbungie.net'], 10)
        self.assertEqual(result['gaming_platform_warnings'], [
            {'domain': 'bungie.net', 'platform': 'bungie.net', 'scope': 'root'},
            {'domain': 'login.bungie.net', 'platform': 'bungie.net', 'scope': 'subdomain'}])
        self.assertFalse(result['automatically_approved'])
