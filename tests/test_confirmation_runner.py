from datetime import datetime, timedelta, timezone
import json
import subprocess
import signal
import sys
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import Mock, patch

from confirmation_runner import bounded_measure, main, run


class FakeClock:
    def __init__(self):
        self.seconds = 0
        self.base = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)

    def monotonic(self):
        return self.seconds

    def sleep(self, seconds):
        self.seconds += seconds

    def utcnow(self):
        return self.base + timedelta(seconds=self.seconds)


def result(clock, direct, vpn=200, target='8.8.8.8'):
    return {'domain': 'example.com', 'started_at': clock.utcnow().isoformat(), 'target_address': target,
            'automatic_route_change': False, 'egress_distinct': True,
            'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': direct}]},
                             {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': vpn}]}]}


class ConfirmationRunnerTests(unittest.TestCase):
    def test_single_domain_panel_decisions(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'new.json'
            argv = ['confirmation_runner.py', 'target.example', 'wan', 'vpn', '--control', 'check.example',
                    '--persistence', '--context', 'home', '--out', str(path), '--browser-confirm']
            for decision in ('cancel', 'expired', 'invalid', 'confirm'):
                with patch.object(sys, 'argv', argv), patch('confirmation_runner.validate_interfaces'), \
                        patch('confirm_change.ask_domain', return_value=decision) as ask, \
                        patch('confirmation_runner.run_controlled', return_value=dict(error_type=None, review={})) as check, \
                        redirect_stderr(StringIO()), redirect_stdout(StringIO()):
                    self.assertEqual(main(), 0 if decision == 'confirm' else 2)
                    ask.assert_called_once_with('target.example', 'check.example', 'wan', 'vpn', identity=None)
                    self.assertEqual(check.call_count, int(decision == 'confirm'))
                    self.assertEqual(path.exists(), decision == 'confirm')

    def test_persistence_preset_is_explicit_and_unambiguous(self):
        args = ['confirmation_runner.py', 'example.com', 'wan', 'vpn']
        with patch('confirmation_runner.run', return_value={'review': {}, 'error_type': None}) as runner, \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            for flags in ([], ['--persistence', '--rounds', '2'], ['--persistence', '--gap-seconds', '60']):
                with patch.object(sys, 'argv', args + flags), self.assertRaises(SystemExit):
                    main()
            runner.assert_not_called()
            with patch.object(sys, 'argv', args + ['--persistence']):
                self.assertEqual(main(), 0)
            self.assertEqual(runner.call_args.args, ('example.com', 'wan', 'vpn', 300, 3600, 3))

    def test_cli_writes_new_private_series_without_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'series.json'
            args = ['confirmation_runner.py', 'example.com', 'wan', 'vpn', '--gap-seconds', '60',
                    '--max-age-seconds', '300', '--out', str(path)]
            result = {'review': {'state': 'inconclusive'}, 'error_type': None}
            with patch.object(sys, 'argv', args), patch('confirmation_runner.signal.signal'), \
                 patch('confirmation_runner.run', return_value=result) as runner, \
                 redirect_stderr(StringIO()), redirect_stdout(StringIO()):
                self.assertEqual(main(), 0)
                self.assertEqual(json.loads(path.read_text(encoding='utf-8')), result)
                if sys.platform != 'win32':
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(SystemExit):
                    main()
                self.assertEqual(runner.call_count, 1)
                self.assertEqual(json.loads(path.read_text(encoding='utf-8')), result)

    def test_cli_returns_nonzero_if_series_has_no_review(self):
        args = ['confirmation_runner.py', 'example.com', 'wan', 'vpn', '--gap-seconds', '60', '--max-age-seconds', '300']
        with patch.object(sys, 'argv', args), patch('confirmation_runner.signal.signal'), \
             patch('confirmation_runner.run', return_value={'review': None, 'error_type': 'TimeoutExpired'}), \
             redirect_stderr(StringIO()), redirect_stdout(StringIO()):
            self.assertEqual(main(), 2)

    def test_sigterm_stops_series_and_restores_handler(self):
        handlers = []
        def remember(_sig, handler):
            handlers.append(handler)
        def interrupted(*_args, **_kwargs):
            handlers[0](signal.SIGTERM, None)
        args = ['confirmation_runner.py', 'example.com', 'wan', 'vpn', '--gap-seconds', '60', '--max-age-seconds', '300']
        with patch.object(sys, 'argv', args), patch('confirmation_runner.signal.getsignal', return_value='previous'), \
             patch('confirmation_runner.signal.signal', side_effect=remember), \
             patch('confirmation_runner.run', side_effect=interrupted), redirect_stderr(StringIO()):
            self.assertEqual(main(), 130)
        self.assertEqual(handlers[-1], 'previous')

    def test_comparison_child_timeout_or_interrupt_is_killed_and_reaped(self):
        for error in (subprocess.TimeoutExpired('child', 45), KeyboardInterrupt()):
            child = Mock(returncode=None)
            child.communicate.side_effect = [error, (b'', b'')]
            with self.subTest(error=type(error).__name__), patch('confirmation_runner.subprocess.Popen', return_value=child):
                with self.assertRaises(type(error)):
                    bounded_measure('example.com', 'wan', 'vpn')
                child.kill.assert_called_once()
                self.assertEqual(child.communicate.call_count, 2)

    def test_comparison_child_success_and_failure(self):
        data = {'domain': 'example.com'}
        child = Mock(returncode=0)
        child.communicate.return_value = (json.dumps(data).encode(), b'')
        with patch('confirmation_runner.subprocess.Popen', return_value=child):
            self.assertEqual(bounded_measure('example.com', 'wan', 'vpn'), data)
        child.returncode = 1
        with patch('confirmation_runner.subprocess.Popen', return_value=child), self.assertRaises(OSError):
            bounded_measure('example.com', 'wan', 'vpn')

    def test_real_sleeping_child_is_stopped_on_timeout_without_network(self):
        real_popen = subprocess.Popen
        children = []
        def fake_child(*_args, **kwargs):
            child = real_popen([sys.executable, '-c', 'import time; time.sleep(20)'], **kwargs)
            children.append(child)
            return child
        try:
            with patch('confirmation_runner.subprocess.Popen', side_effect=fake_child):
                with self.assertRaises(subprocess.TimeoutExpired):
                    bounded_measure('example.com', 'wan', 'vpn', timeout_seconds=0.3)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)

    def call(self, probe, clock, **kwargs):
        with patch('confirmation_runner.validate_interfaces'):
            return run('example.com', 'wan', 'vpn', 60, 300, probe=probe,
                       clock=clock.monotonic, sleep=clock.sleep, utcnow=clock.utcnow, **kwargs)

    def test_repeated_differences_are_spaced_and_not_approved(self):
        clock = FakeClock()
        output = self.call(lambda *_: result(clock, 403), clock)
        self.assertEqual(clock.seconds, 60)
        self.assertEqual(len(output['comparisons']), 2)
        self.assertEqual(output['review']['state'], 'repeated_difference_manual_review')
        self.assertFalse(output['automatically_approved'])
        self.assertFalse(output['network_changes'])

    def test_slower_first_start_does_not_shorten_real_sample_interval(self):
        clock = FakeClock()
        delays = iter([0.75, 0.25, 0])
        def delayed(*_):
            clock.sleep(next(delays))
            return result(clock, 403)
        output = self.call(delayed, clock, rounds=3)
        self.assertEqual(clock.seconds, 121)
        self.assertEqual(output['review']['state'], 'repeated_difference_manual_review')

    def test_requested_third_round_can_disprove_persistent_failure(self):
        for last, state in ((200, 'first_interface_root_responded_latest'),
                            (403, 'repeated_difference_manual_review'), (429, 'inconclusive')):
            with self.subTest(last=last):
                clock = FakeClock()
                answers = iter([403, 403, last])
                output = self.call(lambda *_: result(clock, next(answers)), clock, rounds=3)
                self.assertEqual(clock.seconds, 120)
                self.assertEqual(len(output['comparisons']), 3)
                self.assertEqual(output['review']['state'], state)
                self.assertFalse(output['review']['blocking_confirmed'])
                self.assertFalse(output['automatically_approved'])

    def test_third_round_failure_does_not_keep_provisional_review(self):
        clock = FakeClock()
        def probe(*args):
            if clock.seconds >= 120:
                raise OSError('offline')
            return result(clock, 403)
        output = self.call(probe, clock, rounds=3)
        self.assertIsNone(output['review'])
        self.assertEqual(output['error_type'], 'OSError')
        self.assertFalse(output['automatically_approved'])

    def test_rate_limit_never_causes_another_comparison(self):
        for limited_side in ('wan', 'vpn'):
            clock, calls = FakeClock(), []
            def probe(*_args):
                calls.append(1)
                item = result(clock, 429 if limited_side == 'wan' else 200,
                              vpn=429 if limited_side == 'vpn' else 200)
                if limited_side == 'wan':
                    item['observations'][1] = {'interface': 'vpn', 'error': 'RateLimited'}
                    item['egress_distinct'] = None
                return item
            with self.subTest(limited_side=limited_side):
                output = self.call(probe, clock, rounds=3)
                self.assertEqual(len(calls), 1)
                self.assertNotEqual(output['review']['state'], 'repeated_difference_manual_review')
                self.assertFalse(output['review']['blocking_confirmed'])
                self.assertFalse(output['automatically_approved'])

    def test_progress_reports_wait_without_private_addresses(self):
        clock, events = FakeClock(), []
        with patch('confirmation_runner.validate_interfaces'):
            run('example.com', 'wan', 'vpn', 60, 300, probe=lambda *_: result(clock, 403),
                clock=clock.monotonic, sleep=clock.sleep, utcnow=clock.utcnow,
                progress=lambda *event: events.append(event))
        self.assertEqual(events, [('checking', 1, 2), ('waiting', 2, 2), ('checking', 2, 2)])
        self.assertNotIn('example.com', str(events))

    def test_repeated_connection_timeouts_are_only_a_manual_hint(self):
        clock = FakeClock()
        def probe(*_args):
            data = result(clock, 403)
            data['observations'][0]['attempts'] = [{'error': 'TimeoutError'}]
            return data
        output = self.call(probe, clock)
        self.assertEqual(clock.seconds, 60)
        self.assertEqual(output['review']['state'], 'repeated_difference_manual_review')
        self.assertEqual(output['review']['failure_kind'], 'transport_error')
        self.assertFalse(output['review']['blocking_confirmed'])

    def test_recovery_stops_without_a_third_probe(self):
        clock, calls = FakeClock(), []
        def probe(*_args):
            calls.append(1)
            return result(clock, 403 if len(calls) == 1 else 200)
        output = self.call(probe, clock, rounds=3)
        self.assertEqual(len(calls), 2)
        self.assertEqual(output['review']['state'], 'first_interface_root_responded_latest')

    def test_reset_followed_by_response_never_becomes_candidate(self):
        clock, calls = FakeClock(), []
        def probe(*_args):
            calls.append(1)
            data = result(clock, 200)
            if len(calls) == 1:
                data['observations'][0]['attempts'] = [{'error': 'ConnectionResetError'}]
            return data
        output = self.call(probe, clock, rounds=3)
        self.assertEqual(len(calls), 2)
        self.assertEqual(output['review']['state'], 'first_interface_root_responded_latest')
        self.assertFalse(output['review']['blocking_confirmed'])
        self.assertFalse(output['review']['automatically_approved'])

    def test_target_change_or_error_never_returns_old_candidate(self):
        for mode in ('target', 'error'):
            clock, calls = FakeClock(), []
            def probe(*_args):
                calls.append(1)
                if len(calls) == 2 and mode == 'error':
                    raise OSError('private details')
                return result(clock, 403, target='1.1.1.1' if len(calls) == 2 else '8.8.8.8')
            with self.subTest(mode=mode):
                output = self.call(probe, clock)
                self.assertIsNone(output['review'])
                self.assertNotIn('private details', str(output))
                self.assertEqual(output['error_type'], 'IncomparableComparisons' if mode == 'target' else 'OSError')

    def test_inconclusive_or_successful_first_check_stops_immediately(self):
        for direct, vpn in ((200, 200), (503, 503)):
            clock = FakeClock()
            output = self.call(lambda *_: result(clock, direct, vpn), clock, rounds=3)
            self.assertEqual(len(output['comparisons']), 1)
            self.assertEqual(clock.seconds, 0)
            self.assertEqual(output['review']['state'],
                             'first_interface_root_responded_latest' if direct == 200 else 'inconclusive')

    def test_ru_or_invalid_timing_fails_before_network(self):
        calls = []
        for domain, gap, age, rounds in (('example.ru', 60, 300, 2), ('example.com', 1, 300, 2),
                                          ('example.com', 60, 60, 3), ('example.com', 60, 300, 4)):
            with self.subTest(domain=domain, gap=gap), patch('confirmation_runner.validate_interfaces'), self.assertRaises(ValueError):
                run(domain, 'wan', 'vpn', gap, age, rounds, probe=lambda *_: calls.append(1))
        self.assertEqual(calls, [])

    def test_network_context_is_validated_before_network_and_not_proof(self):
        clock = FakeClock()
        with patch('confirmation_runner.validate_interfaces'):
            output = run('example.com', 'wan', 'vpn', 60, 300, probe=lambda *_: result(clock, 200),
                         clock=clock.monotonic, sleep=clock.sleep, utcnow=clock.utcnow, context_label='home')
            self.assertEqual(output['context_label'], 'home')
            self.assertFalse(output['review']['same_network_verified'])
            with self.assertRaises(ValueError):
                run('example.com', 'wan', 'vpn', 60, 300, probe=lambda *_: self.fail('unexpected network'),
                    context_label='home network')

    def test_clock_or_interface_mismatch_is_inconclusive(self):
        clock = FakeClock()
        ticks = iter([10, 9])
        with patch('confirmation_runner.validate_interfaces'):
            output = run('example.com', 'wan', 'vpn', 60, 300,
                         probe=lambda *_: result(clock, 403), clock=lambda: next(ticks),
                         sleep=clock.sleep, utcnow=clock.utcnow)
        self.assertIsNone(output['review'])
        self.assertEqual(output['error_type'], 'monotonic_clock_changed')
        ticks = iter([0, 30, 20])
        with patch('confirmation_runner.validate_interfaces'):
            output = run('example.com', 'wan', 'vpn', 60, 300,
                         probe=lambda *_: result(clock, 403), clock=lambda: next(ticks),
                         sleep=lambda _seconds: None, utcnow=clock.utcnow)
        self.assertIsNone(output['review'])
        self.assertEqual(output['error_type'], 'monotonic_clock_changed')
        bad = result(clock, 403)
        bad['observations'][0]['interface'] = 'other'
        output = self.call(lambda *_: bad, clock)
        self.assertIsNone(output['review'])
        self.assertEqual(output['error_type'], 'ValueError')


class ControlledRunTests(unittest.TestCase):
    @patch("confirmation_runner.validate_interfaces", lambda *_: None)
    def controlled(self, direct=403, ref=200, recovery=False):
        from confirmation_runner import run_controlled
        clock = FakeClock()
        self.calls = []
        def check(name, first, second):
            self.calls.append(name)
            if name == 'example.com':
                return result(clock, direct)
            return dict(result(clock, ref, target='1.1.1.1'), domain=name)
        return run_controlled('example.com', 'wan', 'vpn', control='check.example', context_label='home',
                              probe=check, utcnow=clock.utcnow, clock=clock.monotonic, sleep=clock.sleep,
                              recovery=recovery)

    def test_recovery_requires_three_successful_pairs(self):
        from control_review import recovery_context, review_candidate, DeferredCandidate
        data = self.controlled(direct=200, recovery=True)
        self.assertEqual(self.calls, ['example.com', 'check.example'] * 3)
        self.assertEqual(data['control_review']['state'], 'recovery_manual_review')
        self.assertFalse(data['control_review']['automatic_removal_allowed'])
        now = '2026-12-03T10:11:00+00:00'
        with self.assertRaises(DeferredCandidate):
            review_candidate(data, 'example.com', 'home', 'wan', 'vpn', now)
        self.assertEqual(recovery_context(data, '2026-12-03T11:11:00+00:00')['state'],
                         'recovery_timing_invalid')
        data['control_series']['comparisons'][1]['observations'][1]['attempts'][0]['http_status'] = 503
        self.assertEqual(recovery_context(data, now)['state'], 'recovery_inconclusive')

    def test_recovery_first_failure_stops(self):
        data = self.controlled(recovery=True)
        self.assertEqual(self.calls, ['example.com'])
        self.assertNotIn('control_review', data)
        data = self.controlled(direct=200, ref=500, recovery=True)
        self.assertEqual(self.calls, ['example.com', 'check.example'])
        self.assertIsNone(data['review'])

    def test_recovery_panel_recomputes_from_reference(self):
        from dashboard import read_confirmation
        from static_report import persistence_message
        data = self.controlled(direct=200, recovery=True)
        with tempfile.TemporaryDirectory() as work, patch('dashboard.datetime', wraps=datetime) as dt:
            dt.now.return_value = datetime(2026, 12, 3, 10, 11, tzinfo=timezone.utc)
            path = Path(work) / 'recovery.json'
            path.write_text(json.dumps(data))
            self.assertIn('Перед удалением', persistence_message(read_confirmation(path)))
            data['control_series']['comparisons'].pop()
            path.write_text(json.dumps(data))
            self.assertIn('не завершена', persistence_message(read_confirmation(path)))

    def test_paired_in_order(self):
        data = self.controlled()
        self.assertEqual(self.calls, ['example.com', 'check.example'] * 3)
        self.assertEqual(data['control_review']['state'], 'http_policy_review')
        self.assertFalse(data['network_changes'])

    def test_no_extra_check_on_success(self):
        self.controlled(direct=200)
        self.assertEqual(self.calls, ['example.com'])

    def test_control_failure_recomputed_in_dashboard(self):
        from dashboard import read_confirmation
        from static_report import persistence_message
        from confirmation_history import combine
        data = self.controlled()
        data['control_series']['comparisons'][1]['observations'][0]['attempts'] = [{'http_status': 500}]
        data['control_review']['state'] = 'transport_review'
        now = datetime(2026, 12, 3, 10, 11, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as work, patch('dashboard.datetime', wraps=datetime) as dt:
            dt.now.return_value = now
            path = Path(work) / 'controlled.json'
            path.write_text(json.dumps(data))
            review = read_confirmation(path)
            self.assertIn('Контрольный сайт тоже', persistence_message(review))
            from static_report import render
            page = render({'candidates': []}, confirmation=review)
            self.assertIn('Контрольный сайт · check.example', page)
            self.assertIn('первый путь — 500', page)
        with self.assertRaises(ValueError):
            combine([data], 300, 3600, now.isoformat())

    def test_reference_failure_stops_remaining_requests(self):
        from dashboard import read_confirmation
        for status in (403, 429, 500):
            data = self.controlled(ref=status)
            self.assertEqual(data['error_type'], 'ControlUnavailable')
            self.assertIsNone(data['review'])
            self.assertEqual(self.calls, ['example.com', 'check.example'])
            self.assertEqual(len(data['comparisons']), 1)
            self.assertEqual(data['comparisons'][0]['domain'], 'example.com')
            self.assertEqual(data['control_series']['error_type'], 'ControlUnavailable')
            with tempfile.TemporaryDirectory() as work:
                path = Path(work) / 'failed.json'
                path.write_text(json.dumps(data), encoding='utf-8')
                expected = {403: 'control_denied', 429: 'control_rate_limit', 500: 'control_server'}
                self.assertEqual(read_confirmation(path), {'run_incomplete': True, 'reason': expected[status]})
                last = data['control_series']['comparisons'][-1]
                last['egress_distinct'] = False
                path.write_text(json.dumps(data), encoding='utf-8')
                self.assertEqual(read_confirmation(path)['reason'],
                                 'control_rate_limit' if status == 429 else 'control_paths')
