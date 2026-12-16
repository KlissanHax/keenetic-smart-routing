import unittest
import json
from pathlib import Path
import tempfile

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

    def test_recovery_requires_service_function(self):
        from control_review import recovery_context
        from domain_policy import service_check
        self.target.update(purpose='recovery', control_series=self.control)
        for domain, expected in [('edge.googlevideo.com','видео'), ('voice.discord.media','звук'),
                                 ('cdn.whatsapp.net','медиа'), ('xboxlive.com','матчу'),
                                 ('api.openai.com','истории'), ('login.live.com','сеанса'),
                                 ('x.cloudfront.net','платформа')]:
            self.assertIn(expected,service_check(domain.upper()+'.'))
            for row in self.target['comparisons']:
                row['domain'] = domain
                row['observations'][0]['attempts'] = [{'http_status':200}]
            result = recovery_context(self.target,self.now)
            self.assertEqual(result['state'],'sensitive_scope_review')
            self.assertFalse(result['automatic_removal_allowed'])
        for domain in ('notwhatsapp.net','youtube.com.example','fakegooglevideo.com','live.com'):
            self.assertIsNone(service_check(domain))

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

    def test_strict_preview_to_verified_receipt_and_undo_offline(self):
        from contextlib import nullcontext, redirect_stdout
        from io import StringIO
        from unittest.mock import patch
        import sys
        import manual_apply as manual
        def snapshot(added):
            return dict(network_changes=False, groups=[dict(name='vpn', excluded_entries=[],
                        entries=['target.example'] if added else [], routes=[dict(interface='WG')])])
        states = {'rc': False, 'sc': False}
        def read(*, source):
            return snapshot(states[source])
        def command(line):
            if line == 'system configuration save':
                states['sc'] = states['rc']
            elif line == 'object-group fqdn vpn include target.example':
                states['rc'] = True
            elif line == 'object-group fqdn vpn no include target.example':
                states['rc'] = False
            else:
                self.fail(line)
            return True
        with tempfile.TemporaryDirectory() as work, patch('manual_apply.datetime') as clock:
            clock.now.return_value.isoformat.return_value = self.now
            root = Path(work)
            name = 'target.example'
            plan = manual.prepare(snapshot(False), 'vpn', 'WG', name)
            (root / 'preview').write_text(json.dumps(manual.proposal(plan)), encoding='utf-8')
            (root / 'paired').write_text(json.dumps(self.target), encoding='utf-8')
            controls = [str(root / 'paired'), 'home', 'wan', 'vpn']
            argv = ['manual_apply.py', '--proposal', str(root / 'preview'), '--require-controls', *controls]
            with patch.object(sys, 'argv', argv), patch('manual_apply.stable_inventory', read), redirect_stdout(StringIO()) as out:
                self.assertEqual(manual.main(), 0)
            preview = json.loads(out.getvalue())
            self.assertEqual(preview['proposal_sha256'], manual.proposal_digest(manual.proposal(plan)))
            options = dict(read=read, command=command, lock=nullcontext)
            def operation():
                return manual.apply('vpn', 'WG', name, preview['dns_configuration_revision'], root / 'backup',
                                    controls=controls, expected_series=preview['series_sha256'], **options)
            result, recorded = manual.run_with_result_file(root / 'receipt', operation)
            self.assertTrue(recorded)
            self.assertEqual(result['checked_series_sha256'], preview['series_sha256'])
            self.assertEqual(states, {'rc': True, 'sc': True})
            receipt = manual.read_receipt(root / 'receipt')
            undone = manual.undo(manual.load_snapshot(root / 'backup'), receipt, 'vpn', 'WG', name,
                                 receipt['after'], root / 'rollback', **options)
            self.assertTrue(undone['saved_state_verified'])
            self.assertEqual(states, {'rc': False, 'sc': False})

    def test_strict_context_and_time(self):
        self.assertFalse(self.check()['automatically_approved'])
        self.assertEqual(self.check()['evidence_deadline_utc'], '2026-12-03T10:20:00+00:00')
        self.target['control_series']['comparisons'][-1]['started_at'] = '2026-12-03T11:09:10+01:00'
        self.assertEqual(self.check()['evidence_deadline_utc'], '2026-12-03T10:19:10+00:00')
        for options in (dict(domain='other.example'), dict(label='office'), dict(first='vpn', second='wan')):
            with self.assertRaises(ValueError):
                self.check(**options)
        self.now = '2026-12-03T10:20:01+00:00'
        with self.assertRaises(ValueError):
            self.check()

    def test_apply_recomputes_freshness_and_pins_exact_bytes(self):
        from manual_apply import check_controls
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'paired.json'
            options = path, 'home', 'wan', 'vpn'
            raw = json.dumps(self.target)
            path.write_text(raw, encoding='utf-8')
            digest = check_controls(options, 'target.example', now=self.now)
            self.assertEqual(len(digest), 64)
            with self.assertRaises(ValueError):
                check_controls(options, 'target.example', digest, now='2026-12-03T10:20:01+00:00')
            path.write_text(raw + ' ', encoding='utf-8')
            with self.assertRaises(ValueError):
                check_controls(options, 'target.example', digest, now=self.now)
            path.write_text('{"error_type":null,' + raw[1:], encoding='utf-8')
            with self.assertRaises(ValueError):
                check_controls(options, 'target.example', now=self.now)

    def test_http_and_unhealthy_control_suppress_proposal(self):
        self.target['control_series']['comparisons'][1]['observations'][0]['attempts'] = [{'http_status': 429}]
        with self.assertRaises(ValueError):
            self.check()
        self.target = dict(series(), control_series=series(True))
        with self.assertRaises(ValueError):
            self.check()
