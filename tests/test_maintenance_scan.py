from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from maintenance_scan import prepare, resume_plan, run, stop_marker, sequence_progress


def snapshot(entries):
    return {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
            'groups': [{'name': 'vpn', 'entries': entries, 'excluded_entries': [], 'routes': []}]}


class MaintenanceScanTests(unittest.TestCase):
    def test_sequence_cli_counts_repeats_and_preserves_group_order(self):
        names = ['site%02d.example.com' % n for n in range(31)]
        data = snapshot(names + ['example.ru', 'hidden.onion'])
        data['groups'].append(dict(data['groups'][0], name='extra', entries=[names[0], 'extra.example']))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            path.write_text(json.dumps(data), encoding='utf-8')
            args = [sys.executable, 'maintenance_scan.py', str(path), '--group', 'extra', '--group', 'vpn']
            result = subprocess.run(args + ['--sequence'], capture_output=True, check=True)
            plan = json.loads(result.stdout)
            self.assertFalse(plan['probes_started'])
            self.assertEqual(plan['unique_domains'], 32)
            self.assertEqual(plan['duplicate_rows'], 1)
            self.assertEqual(plan['maximum_comparisons'], 99)
            self.assertEqual(plan['groups'][1]['skipped'], 2)
            self.assertEqual([row['count'] for row in plan['batches']], [2, 30, 1])
            for row in plan['batches']:
                batch = prepare(data, row['group'], offset=row['offset'])
                self.assertEqual(len(batch['selected']), row['count'])
                self.assertEqual(batch['snapshot_fingerprint'], plan['snapshot_fingerprint'])
            for options in ([], ['--sequence', '--execute'], ['--sequence', '--group', 'vpn']):
                self.assertNotEqual(subprocess.run(args + options, capture_output=True).returncode, 0)

    def test_later_cli_batch_requires_matching_saved_snapshot(self):
        names = ['site%02d.example.com' % n for n in range(35)]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            path.write_text(json.dumps(snapshot(names)), encoding='utf-8')
            base = [sys.executable, 'maintenance_scan.py', str(path), '--group', 'vpn']
            initial = json.loads(subprocess.run(base, capture_output=True, text=True, encoding='utf-8', check=True).stdout)
            denied = subprocess.run(base + ['--offset', '30'], capture_output=True)
            self.assertNotEqual(denied.returncode, 0)
            allowed = subprocess.run(base + ['--offset', '30', '--expect-snapshot', initial['snapshot_fingerprint']],
                                     capture_output=True, text=True, encoding='utf-8', check=True)
            self.assertEqual(len(json.loads(allowed.stdout)['selected']), 5)
            digest = json.loads(allowed.stdout)['batch_sha256']
            args = base + ['--offset', '30', '--expect-batch', digest]
            verified = subprocess.run(args, capture_output=True, check=True)
            self.assertEqual(json.loads(verified.stdout), json.loads(allowed.stdout))
            self.assertNotEqual(subprocess.run(base + ['--expect-batch', digest], capture_output=True).returncode, 0)
            names.append('new.example.com')
            path.write_text(json.dumps(snapshot(names)), encoding='utf-8')
            self.assertNotEqual(subprocess.run(args, capture_output=True).returncode, 0)
            changed = subprocess.run(base + ['--offset', '30', '--expect-snapshot', initial['snapshot_fingerprint']],
                                     capture_output=True)
            self.assertNotEqual(changed.returncode, 0)

    def test_cli_without_execute_only_prepares_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'snapshot.json'
            path.write_text(json.dumps(snapshot(['example.com', 'service.ru'])), encoding='utf-8')
            completed = subprocess.run([sys.executable, 'maintenance_scan.py', str(path), '--group', 'vpn'],
                                       capture_output=True, text=True, encoding='utf-8', check=True)
            result = json.loads(completed.stdout)
            self.assertEqual(result['selected'], ['example.com'])
            self.assertFalse(result['network_changes'])
            self.assertEqual(list(Path(directory).iterdir()), [path])
            refused = subprocess.run([sys.executable, 'maintenance_scan.py', str(path), '--group', 'vpn', '--execute'],
                                     capture_output=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertEqual(list(Path(directory).iterdir()), [path])

    def test_plan_bounds_batch_and_excludes_ru_and_onion(self):
        names = ['site%02d.example.com' % n for n in range(35)]
        result = prepare(snapshot(names + ['example.ru', 'hidden.onion']), 'vpn')
        self.assertEqual(len(result['selected']), 30)
        self.assertEqual(result['not_selected'], 5)
        self.assertEqual(result['skipped_special_or_invalid'], 2)
        self.assertEqual(result['next_offset'], 30)
        second = prepare(snapshot(names + ['example.ru', 'hidden.onion']), 'vpn', offset=30)
        self.assertEqual(len(second['selected']), 5)
        self.assertIsNone(second['next_offset'])
        self.assertFalse(set(second['selected']) & set(result['selected']))
        self.assertEqual(second['snapshot_fingerprint'], result['snapshot_fingerprint'])
        with self.assertRaises(ValueError):
            prepare(snapshot(names), 'vpn', ['site00.example.com'], offset=30)
        self.assertFalse(result['snapshot_freshness_verified'])
        for selected in (['example.ru'], ['hidden.onion'], ['site00.example.com'] * 2):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                prepare(snapshot(names + ['example.ru', 'hidden.onion']), 'vpn', selected)

    def fixture(self):
        ticks = [0.0]
        calls = []
        base = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
        def probe(name, first, second, *, timeout_seconds):
            calls.append((name, ticks[0], timeout_seconds))
            return {'domain': name, 'started_at': (base + timedelta(seconds=ticks[0])).isoformat(),
                    'target_address': '8.8.8.8', 'automatic_route_change': False, 'egress_distinct': True,
                    'observations': [{'interface': first, 'egress_stable': True, 'attempts': [{'http_status': 200}]},
                                     {'interface': second, 'egress_stable': True, 'attempts': [{'http_status': 200}]}]}
        return ticks, calls, base, probe

    @patch('maintenance_scan.validate_interfaces')
    def test_path_failure_stops_batch_without_reusing_evidence(self, _interfaces):
        from dashboard import read_maintenance_report
        data = snapshot(['a.example.com', 'b.example.com'])
        for fault in ('same', 'unknown', 'changed', 'binding'):
            ticks, calls, base, probe = self.fixture()
            def faulty(*args, **kwargs):
                item = probe(*args, **kwargs)
                if fault in ('same', 'unknown'):
                    item['egress_distinct'] = False if fault == 'same' else None
                elif fault == 'changed':
                    item['observations'][0]['egress_stable'] = False
                else:
                    item['observations'][1]['error'] = 'BindingUnverified'
                return item
            result = run(prepare(data, 'vpn'), 'wan', 'vpn', probe=faulty, utcnow=lambda: base,
                         sleep=lambda n: ticks.__setitem__(0, ticks[0] + n), clock=lambda: ticks[0])
            self.assertEqual(len(calls), 1)
            self.assertEqual(result['reason'], 'paths_unverified')
            panel = read_maintenance_report(None, base, data=result)
            self.assertEqual(panel['reason'], 'paths_unverified')
            self.assertEqual([r['state'] for r in result['results']], ['incomplete'] * 2)
            with self.assertRaises(ValueError):
                resume_plan(data, 'vpn', result, base)

    @patch('maintenance_scan.validate_interfaces')
    def test_short_final_batch_does_not_inflate_remaining_work(self, _interfaces):
        from dashboard import progress_bar
        data = snapshot(['site%02d.example.com' % n for n in range(31)])
        ticks, calls, base, probe = self.fixture()
        now = lambda: base + timedelta(seconds=ticks[0])
        report = run(prepare(data, 'vpn'), 'wan', 'vpn', probe=probe, utcnow=now,
                     sleep=lambda n: ticks.__setitem__(0, ticks[0] + n), clock=lambda: ticks[0])
        state = sequence_progress(data, ['vpn'], [report], now())
        self.assertEqual(state['completed_batches'], 1)
        self.assertEqual(state['remaining_rows'], 1)
        self.assertIn('96%', progress_bar('rows', state['completed_rows'], state['total_rows']))

    def test_sequence_requires_ordered_complete_reports_for_same_snapshot(self):
        ticks, calls, base, probe = self.fixture()
        data = snapshot(['a.example.com'])
        data['groups'].append(dict(data['groups'][0], name='extra', entries=['b.example.com']))
        now = lambda: base + timedelta(seconds=ticks[0])
        names = ['vpn', 'extra']
        with patch('maintenance_scan.validate_interfaces'):
            reports = [run(prepare(data, name), 'wan', 'vpn', probe=probe, clock=lambda: ticks[0],
                           sleep=lambda value: ticks.__setitem__(0, ticks[0] + value), utcnow=now)
                       for name in names]
        def progress(*items):
            return sequence_progress(data, names, items, now())
        self.assertEqual(progress()['current_batch']['group'], 'vpn')
        self.assertEqual(progress(reports[0])['current_batch']['group'], 'extra')
        final = progress(*reports)
        self.assertEqual(final['sequence_state'], 'reports_complete')
        self.assertIsNone(final['current_batch'])
        self.assertFalse(final['automatic_removal_allowed'])
        lost = json.loads(json.dumps(reports[1]))
        lost['results'][0]['comparisons'][-1]['egress_distinct'] = False
        for reason in ('paths_unverified', 'completed', 'interrupted', 'time_limit'):
            lost['reason'] = reason
            stalled = progress(reports[0], lost)
            self.assertEqual(stalled['sequence_state'], 'restart_batch')
            self.assertEqual(stalled['completed_batches'], 1)
            self.assertEqual(stalled['completed_rows'], 1)
            self.assertEqual(stalled['remaining_rows'], 1)
            self.assertEqual(stalled['current_batch']['group'], 'extra')
            with self.assertRaises(ValueError):
                resume_plan(data, 'extra', lost, now())
        for bad in ([reports[1]], reports * 2, [reports[0], reports[0]],
                    [dict(reports[0], snapshot_fingerprint='0' * 64)],
                    [dict(reports[0], window_offset=None)], [dict(reports[0], interfaces=['vpn', 'wan'])]):
            with self.assertRaises(ValueError):
                progress(*bad)
        partial = json.loads(json.dumps(reports[0]))
        partial['results'][0]['comparisons'].pop()
        self.assertEqual(progress(partial)['sequence_state'], 'review_required')
        partial['reason'] = 'time_limit'
        self.assertEqual(progress(partial)['sequence_state'], 'resume_batch')
        with self.assertRaises(ValueError):
            progress(partial, reports[1])
        partial['results'][0]['error_type'] = 'RateLimited'
        self.assertEqual(progress(partial)['sequence_state'], 'review_required')

    def test_probes_are_sequential_spaced_and_never_approve_removal(self):
        ticks, calls, base, probe = self.fixture()
        plan = prepare(snapshot(['a.example.com', 'b.example.com']), 'vpn')
        with patch('maintenance_scan.validate_interfaces'):
            result = run(plan, 'wan', 'vpn', probe=probe, clock=lambda: ticks[0],
                         sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual([name for name, _, _ in calls], ['a.example.com', 'b.example.com'] * 3)
        self.assertGreaterEqual(calls[1][1] - calls[0][1], 2)
        self.assertGreaterEqual(calls[2][1] - calls[0][1], 300)
        self.assertEqual(result['reason'], 'completed')
        self.assertTrue(all(item['state'] == 'repeated_root_responses_review_manually' for item in result['results']))
        self.assertFalse(result['automatic_removal_allowed'])
        self.assertFalse(result['actual_route_verified'])

    def test_pause_fails_closed_when_control_directory_changes(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / 'control'
            folder.mkdir()
            identity = folder.stat()
            marker = folder / 'pause'
            self.assertFalse(stop_marker(marker, identity))
            folder.rename(Path(work) / 'previous')
            self.assertTrue(stop_marker(marker, identity))
            folder.mkdir()
            self.assertTrue(stop_marker(marker, identity))
            marker.touch()
            self.assertTrue(stop_marker(marker, folder.stat()))

    def test_marker_interrupts_wait_and_retains_resumable_sample(self):
        ticks, calls, base, probe = self.fixture()
        snap = snapshot(['a.example.com'])
        events = []
        with tempfile.TemporaryDirectory() as directory, patch('maintenance_scan.validate_interfaces'):
            marker = Path(directory) / 'pause'
            def wait(seconds):
                ticks[0] += seconds
                marker.write_bytes(b'untouched')
            result = run(prepare(snap, 'vpn'), 'wan', 'vpn', probe=probe, clock=lambda: ticks[0],
                         sleep=wait, utcnow=lambda: base + timedelta(seconds=ticks[0]),
                         stop_requested=lambda: stop_marker(marker), progress=lambda *args: events.append(args))
            self.assertEqual(marker.read_bytes(), b'untouched')
            self.assertEqual(events, [(1, 1, 0, 1)])
            self.assertEqual(len(calls), 1)
            self.assertEqual(result['reason'], 'interrupted')
            self.assertLessEqual(ticks[0], 5)
            _, resumed = resume_plan(snap, 'vpn', result, base + timedelta(seconds=ticks[0]))
            self.assertEqual(len(resumed['histories']['a.example.com']), 1)

    def test_stop_before_first_comparison(self):
        with patch('maintenance_scan.validate_interfaces'):
            result = run(prepare(snapshot(['a.example.com']), 'vpn'), 'wan', 'vpn',
                         probe=self.fail, stop_requested=lambda: True)
        self.assertEqual(result['reason'], 'interrupted')
        self.assertFalse(result['results'][0]['comparisons'])

    def test_deadline_keeps_only_incomplete_results(self):
        ticks, calls, base, probe = self.fixture()
        plan = prepare(snapshot(['a.example.com']), 'vpn')
        with patch('maintenance_scan.validate_interfaces'):
            result = run(plan, 'wan', 'vpn', seconds=60, probe=probe, clock=lambda: ticks[0],
                         sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(result['reason'], 'time_limit')
        self.assertEqual(len(calls), 1)
        self.assertEqual(result['results'][0]['state'], 'incomplete')

    def test_resume_only_missing_samples_in_original_window(self):
        ticks, calls, base, probe = self.fixture()
        snap = snapshot(['a.example.com', 'b.example.com', 'c.example.com'])
        plan = prepare(snap, 'vpn')
        def partial(name, *args, **kwargs):
            if name == 'c.example.com' and sum(n == name for n, _, _ in calls) == 2:
                raise KeyboardInterrupt
            item = probe(name, *args, **kwargs)
            if name == 'b.example.com':
                item['observations'][0]['attempts'][0]['http_status'] = 429
            return item
        timing = dict(clock=lambda: ticks[0], sleep=lambda dt: ticks.__setitem__(0, ticks[0] + dt),
                      utcnow=lambda: base + timedelta(seconds=ticks[0]))
        # A is complete, B rate-limited, C interrupted before its last comparison.
        with patch('maintenance_scan.validate_interfaces'):
            report = run(plan, 'wan', 'vpn', probe=partial, **timing)
            plan2, prior = resume_plan(snap, 'vpn', report, timing['utcnow']())
            output = run(plan2, 'wan', 'vpn', probe=probe, resumed=prior, **timing)
        self.assertEqual(report['reason'], 'interrupted')
        self.assertEqual([len(r['comparisons']) for r in report['results']], [3, 1, 2])
        self.assertEqual([n for n, _, _ in calls], ['a.example.com','b.example.com','c.example.com',
                         'a.example.com','c.example.com','a.example.com','c.example.com'])
        self.assertEqual(output['results'][0], dict(report['results'][0], state='repeated_root_responses_review_manually'))
        self.assertEqual(output['results'][1]['error_type'], 'RateLimited')
        self.assertEqual(output['results'][2]['state'], 'repeated_root_responses_review_manually')
        self.assertEqual(output['snapshot_fingerprint'], plan['snapshot_fingerprint'])

    def test_resume_after_timeout_preserves_wait_and_rejects_changed_inputs(self):
        ticks, calls, base, probe = self.fixture()
        snap = snapshot(['a.example.com'])
        timing = dict(clock=lambda: ticks[0], sleep=lambda dt: ticks.__setitem__(0, ticks[0] + dt),
                      utcnow=lambda: base + timedelta(seconds=ticks[0]))
        with patch('maintenance_scan.validate_interfaces'):
            prior = run(prepare(snap, 'vpn'), 'wan', 'vpn', seconds=60, probe=probe, **timing)
            # Existing partial reports can identify interfaces through actual measurements.
            del prior['interfaces'], prior['spacing_seconds']
            plan, resume = resume_plan(snap, 'vpn', prior, timing['utcnow']())
            with self.assertRaises(ValueError):
                run(plan, 'vpn', 'wan', probe=probe, resumed=resume, **timing)
            self.assertEqual(len(calls), 1)
            output = run(plan, 'wan', 'vpn', probe=probe, resumed=resume, **timing)
        self.assertEqual([t for _, t, _ in calls], [0, 300, 600])
        self.assertEqual(output['results'][0]['state'], 'repeated_root_responses_review_manually')
        for data, device, now in ((prior, snapshot(['other.example.com']), timing['utcnow']()),
                                  (prior, snap, base + timedelta(days=2)),
                                  (dict(prior, reason='clock_changed'), snap, timing['utcnow']()),
                                  (dict(prior, results=prior['results'] * 2), snap, timing['utcnow']()),
                                  (dict(prior, interfaces=['vpn', 'wan']), snap, timing['utcnow']())):
            with self.assertRaises(ValueError):
                resume_plan(device, 'vpn', data, now)

    def test_resume_rejects_samples_too_close_together(self):
        ticks, calls, base, probe = self.fixture()
        snap = snapshot(['a.example.com'])
        timing = dict(clock=lambda: ticks[0], sleep=lambda dt: ticks.__setitem__(0, ticks[0] + dt),
                      utcnow=lambda: base + timedelta(seconds=ticks[0]))
        with patch('maintenance_scan.validate_interfaces'):
            prior = run(prepare(snap, 'vpn'), 'wan', 'vpn', seconds=60, probe=probe, **timing)
        first = prior['results'][0]['comparisons'][0]
        second = json.loads(json.dumps(first))
        second['started_at'] = (base + timedelta(seconds=30)).isoformat()
        prior['results'][0]['comparisons'].append(second)
        with self.assertRaises(ValueError):
            resume_plan(snap, 'vpn', prior, timing['utcnow']())
        self.assertEqual(len(calls), 1)

    @patch('maintenance_scan.validate_interfaces')
    def test_real_sample_spacing_survives_variable_child_startup(self, _interfaces):
        ticks, calls, base, probe = self.fixture()
        delays = iter([0.75, 0.25, 0])
        def delayed(*args, **kwargs):
            ticks[0] += next(delays)
            return probe(*args, **kwargs)
        run(prepare(snapshot(['a.example.com']), 'vpn'), 'wan', 'vpn', probe=delayed,
            clock=lambda: ticks[0], sleep=lambda dt: ticks.__setitem__(0, ticks[0] + dt),
            utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual([row[1] for row in calls], [0.75, 301, 601])

    def test_pause_starts_after_previous_probe_finishes(self):
        ticks, calls, base, probe = self.fixture()
        def slow(*args, **kwargs):
            item = probe(*args, **kwargs)
            ticks[0] += 10
            return item
        plan = prepare(snapshot(['a.example.com', 'b.example.com']), 'vpn')
        with patch('maintenance_scan.validate_interfaces'):
            run(plan, 'wan', 'vpn', probe=slow, clock=lambda: ticks[0],
                sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertGreaterEqual(calls[1][1] - (calls[0][1] + 10), 2)

    def test_interruption_preserves_partial_evidence_without_recovery_claim(self):
        ticks, calls, base, probe = self.fixture()
        def interrupted(name, *args, **kwargs):
            if name == 'b.example.com':
                raise KeyboardInterrupt()
            return probe(name, *args, **kwargs)
        plan = prepare(snapshot(['a.example.com', 'b.example.com']), 'vpn')
        with patch('maintenance_scan.validate_interfaces'):
            result = run(plan, 'wan', 'vpn', probe=interrupted, clock=lambda: ticks[0],
                         sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(result['reason'], 'interrupted')
        self.assertEqual(len(result['results'][0]['comparisons']), 1)
        self.assertTrue(all(item['state'] == 'incomplete' for item in result['results']))
        self.assertFalse(result['automatic_removal_allowed'])

    def test_interruption_during_pause_does_not_start_another_probe(self):
        ticks, calls, base, probe = self.fixture()
        plan = prepare(snapshot(['a.example.com', 'b.example.com']), 'vpn')
        def stop_sleep(_seconds):
            raise KeyboardInterrupt()
        with patch('maintenance_scan.validate_interfaces'):
            result = run(plan, 'wan', 'vpn', probe=probe, clock=lambda: ticks[0], sleep=stop_sleep,
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(result['reason'], 'interrupted')
        self.assertEqual([name for name, _, _ in calls], ['a.example.com'])
        self.assertTrue(all(item['state'] == 'incomplete' for item in result['results']))

    def test_changed_destination_never_becomes_a_recovery_hint(self):
        ticks, calls, base, probe = self.fixture()
        def changed(*args, **kwargs):
            item = probe(*args, **kwargs)
            if len(calls) == 3:
                item['target_address'] = '1.1.1.1'
            return item
        plan = prepare(snapshot(['a.example.com']), 'vpn')
        with patch('maintenance_scan.validate_interfaces'):
            result = run(plan, 'wan', 'vpn', probe=changed, clock=lambda: ticks[0],
                         sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(result['results'][0]['state'], 'incomparable')
        self.assertFalse(result['automatic_removal_allowed'])

    def test_failure_does_not_repeat_that_domain(self):
        ticks, calls, base, probe = self.fixture()
        def failing(name, *args, **kwargs):
            if name == 'a.example.com':
                calls.append((name, ticks[0], 0))
                raise OSError('synthetic')
            return probe(name, *args, **kwargs)
        plan = prepare(snapshot(['a.example.com', 'b.example.com']), 'vpn')
        with patch('maintenance_scan.validate_interfaces'):
            result = run(plan, 'wan', 'vpn', probe=failing, clock=lambda: ticks[0],
                         sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(sum(name == 'a.example.com' for name, _, _ in calls), 1)
        self.assertEqual(result['results'][0]['state'], 'probe_failed')

    @patch('maintenance_scan.validate_interfaces')
    def test_only_consecutive_probe_failures_stop_the_batch(self, _interfaces):
        from dashboard import read_maintenance_report
        for successes, expected in ((set(), 3), ({2}, 6), ({2, 5}, 11)):
            ticks, calls, base, probe = self.fixture()
            data = snapshot(['site%d.example' % n for n in range(7)])
            def failing(name, *args, **kwargs):
                if int(name[4]) in successes:
                    return probe(name, *args, **kwargs)
                calls.append((name, ticks[0], 0))
                raise OSError('private diagnostic')
            now = lambda: base + timedelta(seconds=ticks[0])
            report = run(prepare(data, 'vpn'), 'wan', 'vpn', probe=failing, utcnow=now,
                         clock=lambda: ticks[0], sleep=lambda dt: ticks.__setitem__(0, ticks[0] + dt))
            self.assertEqual(len(calls), expected)
            self.assertNotIn('private diagnostic', json.dumps(report))
            if expected == 11:
                self.assertEqual(report['reason'], 'completed')
                continue
            self.assertEqual(report['reason'], 'probe_failures')
            self.assertEqual(read_maintenance_report(None, now().isoformat(), data=report)['needs_repeat'], 7)
            state = sequence_progress(data, ['vpn'], [report], now())
            self.assertEqual(state['sequence_state'], 'review_required')
            self.assertEqual(state['completed_rows'], 0)
            with self.assertRaises(ValueError):
                resume_plan(data, 'vpn', report, now())

    def test_rate_limit_stops_that_domain_and_keeps_other_checks(self):
        ticks, calls, base, probe = self.fixture()
        def limited(name, *args, **kwargs):
            item = probe(name, *args, **kwargs)
            if name == 'a.example.com':
                item['observations'][0]['attempts'][0]['http_status'] = 429
            return item
        plan = prepare(snapshot(['a.example.com', 'b.example.com']), 'vpn')
        with patch('maintenance_scan.validate_interfaces'):
            result = run(plan, 'wan', 'vpn', probe=limited, clock=lambda: ticks[0],
                         sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(sum(name == 'a.example.com' for name, _, _ in calls), 1)
        self.assertEqual(sum(name == 'b.example.com' for name, _, _ in calls), 3)
        self.assertEqual(result['results'][0]['error_type'], 'RateLimited')
        self.assertEqual(result['results'][0]['comparisons'][0]['observations'][0]['attempts'][0]['http_status'], 429)
        self.assertFalse(result['automatic_removal_allowed'])

    def test_oversized_comparison_is_not_saved_or_retried(self):
        ticks, calls, base, probe = self.fixture()
        def oversized(*args, **kwargs):
            item = probe(*args, **kwargs)
            item['padding'] = 'x' * 20000
            return item
        plan = prepare(snapshot(['a.example.com']), 'vpn')
        with patch('maintenance_scan.validate_interfaces'):
            result = run(plan, 'wan', 'vpn', probe=oversized, clock=lambda: ticks[0],
                         sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(len(calls), 1)
        self.assertEqual(result['results'][0]['state'], 'probe_failed')
        self.assertEqual(result['results'][0]['comparisons'], [])

    def test_round_checkpoints_resume_only_remaining_requests(self):
        from maintenance_scan import save_report
        ticks, calls, base, probe = self.fixture()
        data = snapshot(['a.example.com', 'b.example.com'])
        plan = prepare(data, 'vpn')
        now = lambda: base + timedelta(seconds=ticks[0])
        options = dict(probe=probe, clock=lambda: ticks[0], sleep=lambda v: ticks.__setitem__(0, ticks[0]+v),
                       utcnow=now)
        marks = []
        with patch('maintenance_scan.validate_interfaces'), tempfile.TemporaryDirectory() as work:
            finished = run(plan, 'wan', 'vpn', checkpoint=marks.append, **options)
            self.assertEqual(finished['reason'], 'completed')
            self.assertEqual([x['checkpoint_round'] for x in marks], [1, 2])
            for index, mark in enumerate(marks, 1):
                self.assertEqual(mark['reason'], 'interrupted')
                self.assertTrue(all(len(row['comparisons']) == index for row in mark['results']))
                self.assertFalse(mark['automatic_removal_allowed'])
            path = Path(work) / 'round2.json'
            save_report(path, marks[1])
            with self.assertRaises(FileExistsError):
                save_report(path, marks[0])
            selected, saved = resume_plan(data, 'vpn', json.loads(path.read_bytes()), now())
            from dashboard import read_maintenance_report
            self.assertEqual(read_maintenance_report(path, now().isoformat())['checkpoint_round'], 2)
            for number in (1, True, 3):
                with self.assertRaises(ValueError):
                    resume_plan(data, 'vpn', dict(marks[1], checkpoint_round=number), now())
            calls.clear()
            result = run(selected, 'wan', 'vpn', resumed=saved, checkpoint=self.fail, **options)
            self.assertEqual(len(calls), 2)
            self.assertTrue(all(len(row['comparisons']) == 3 for row in result['results']))

    def test_checkpoint_disk_failure_stops_before_next_round(self):
        ticks, calls, base, probe = self.fixture()
        plan = prepare(snapshot(['a.example.com']), 'vpn')
        def failed(data):
            raise OSError('disk full')
        with patch('maintenance_scan.validate_interfaces'), self.assertRaises(OSError):
            run(plan, 'wan', 'vpn', checkpoint=failed, probe=probe, clock=lambda: ticks[0],
                sleep=lambda v: ticks.__setitem__(0, ticks[0]+v), utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(len(calls), 1)

    def test_browser_consent_bound_to_batch_before_any_probes(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from maintenance_scan import main, batch_digest
        data = snapshot(['a.example.com', 'b.example.com'])
        digest = batch_digest(prepare(data, 'vpn'))
        with tempfile.TemporaryDirectory() as work, patch('maintenance_scan.validate_interfaces'), \
                patch('maintenance_scan.run') as start, patch('confirm_change.ask_batch') as ask, \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            path = Path(work) / 'snapshot.json'
            path.write_text(json.dumps(data))
            out = Path(work) / 'result.json'
            argv = ['maintenance_scan.py', str(path), '--group', 'vpn', '--out', str(out),
                    '--first-interface', 'wan', '--second-interface', 'vpn', '--execute', '--browser-confirm']
            with patch.object(sys, 'argv', argv), self.assertRaises(SystemExit):
                main()
            ask.assert_not_called()
            argv += ['--expect-batch', digest]
            with patch.object(sys, 'argv', argv):
                for answer in ('cancel', 'expired', 'invalid'):
                    ask.return_value = answer
                    self.assertEqual(main(), 2)
                def change(*args):
                    path.write_text(json.dumps(snapshot(['other.example'])))
                    return 'confirm'
                ask.side_effect = change
                with self.assertRaises(SystemExit):
                    main()
                start.assert_not_called()
                self.assertFalse(out.exists())
                path.write_text(json.dumps(data))
                ask.side_effect = None
                ask.return_value = 'confirm'
                start.return_value = {'reason': 'completed', 'results': []}
                self.assertEqual(main(), 0)
                start.assert_called_once()
                self.assertEqual(start.call_args.args[0]['selected'], ['a.example.com', 'b.example.com'])
