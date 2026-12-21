import unittest
import tempfile
from pathlib import Path
from datetime import datetime, timedelta, timezone

from audit_schedule import Schedule, resolve_zone, dispatch


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 31, 3, 0, 35, tzinfo=timezone.utc)

    def test_off_allows_manual_without_creating_a_slot(self):
        self.assertEqual(Schedule().decide(self.now, busy=False)['action'], 'wait')
        result = Schedule().decide(self.now, busy=False, manual=True)
        self.assertEqual(result['action'], 'manual')
        self.assertIsNone(result['next_local'])
        self.assertIsNone(result['consume_slot'])

    def test_single_slot_even_on_restart_or_overlap(self):
        schedule = Schedule('daily')
        for manual, busy, expected in [(False, False, 'scheduled'), (True, False, 'manual'),
                                       (True, True, 'busy'), (False, True, 'busy')]:
            action = schedule.decide(self.now, busy=busy, manual=manual)
            self.assertEqual(action['action'], expected)
            prior = datetime.fromisoformat(action['consume_slot'])
            self.assertEqual(schedule.decide(self.now, busy=False, last_slot=prior)['action'], 'wait')
            self.assertEqual(action['next_local'], '2027-01-01T03:00:00+00:00')

    def test_no_catchup_or_replay(self):
        schedule = Schedule('daily')
        self.assertEqual(schedule.decide(self.now + timedelta(minutes=1), busy=False)['action'], 'wait')
        result = schedule.decide(self.now, busy=False, last_slot=self.now + timedelta(days=1))
        self.assertTrue(result['clock_reversed'])
        self.assertEqual(result['action'], 'wait')

    def test_week_and_short_months(self):
        self.assertEqual(Schedule('weekly', day=1).next_after(self.now).isoformat(), '2027-01-04T03:00:00+00:00')
        monthly = Schedule('monthly', day=31)
        for year, day in [(2027, 28), (2028, 29)]:
            feb = monthly.next_after(datetime(year, 1, 31, 4, tzinfo=timezone.utc))
            self.assertEqual((feb.month, feb.day), (2, day))
            self.assertEqual(monthly.next_after(feb).day, 31)

    def test_dst_gap_skipped_and_fold_once(self):
        try:
            resolve_zone('Europe/Berlin')
        except ValueError:
            self.skipTest('no IANA database')
        schedule = Schedule('daily', '02:30', 'Europe/Berlin')
        spring = schedule.next_after(datetime(2026, 3, 29, tzinfo=timezone.utc))
        self.assertEqual(spring.day, 30)
        autumn = schedule.next_after(datetime(2026, 10, 25, tzinfo=timezone.utc))
        self.assertEqual(autumn.fold, 0)
        self.assertEqual(schedule.next_after(autumn).day, 26)

    def test_invalid_calendar(self):
        for kwargs in (dict(at='24:00'), dict(frequency='monthly', day=True),
                       dict(frequency='weekly', day=8), dict(day=1), dict(zone='../UTC')):
            with self.assertRaises(ValueError):
                Schedule(**kwargs)
        with self.assertRaises(ValueError):
            Schedule('daily').next_after(datetime(2026, 1, 1))

    def test_restart_after_failed_job_does_not_repeat_slot(self):
        with tempfile.TemporaryDirectory() as work:
            def failing():
                raise RuntimeError('interrupted')
            with self.assertRaises(RuntimeError):
                dispatch(Schedule('daily'), work, failing, clock=lambda: self.now)
            result = dispatch(Schedule('daily'), work, self.fail, clock=lambda: self.now)
            self.assertFalse(result['started'])
            self.assertEqual(result['action'], 'wait')
            calls = []
            dispatch(Schedule('daily'), work, lambda: calls.append(1),
                     clock=lambda: self.now + timedelta(days=1))
            self.assertEqual(calls, [1])

    def test_no_concurrent_manual_job(self):
        with tempfile.TemporaryDirectory() as work:
            def nested():
                other = dispatch(Schedule(), work, self.fail, manual=True)
                self.assertEqual(other['action'], 'busy')
            self.assertTrue(dispatch(Schedule(), work, nested, manual=True)['started'])
            self.assertFalse((Path(work) / 'last-slot.utc').exists())

    def test_manual_job_occupies_its_last_minute_even_without_a_separate_tick(self):
        for fail in (True, False):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as work:
                current = self.now - timedelta(minutes=10)
                schedule = Schedule('daily')
                def activity():
                    nonlocal current
                    current = self.now
                    if fail:
                        raise RuntimeError('interrupted')
                def start():
                    return dispatch(schedule, work, activity, manual=True, clock=lambda: current)
                if fail:
                    with self.assertRaises(RuntimeError):
                        start()
                else:
                    self.assertEqual(start()['next_local'], '2027-01-01T03:00:00+00:00')
                self.assertEqual(dispatch(schedule, work, self.fail, clock=lambda: current)['action'], 'wait')
                current += timedelta(days=1)
                self.assertTrue(dispatch(schedule, work, lambda: None, clock=lambda: current)['started'])

    def test_finishing_just_before_due_does_not_skip_the_next_minute(self):
        with tempfile.TemporaryDirectory() as work:
            schedule = Schedule('daily')
            ticks = iter([self.now - timedelta(minutes=2), self.now.replace(minute=0, second=0) - timedelta(seconds=1)])
            dispatch(schedule, work, lambda: None, manual=True, clock=lambda: next(ticks))
            self.assertFalse((Path(work) / 'last-slot.utc').exists())
            self.assertTrue(dispatch(schedule, work, lambda: None, clock=lambda: self.now)['started'])

    def test_invalid_state_stops_before_callback(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'last-slot.utc'
            for value in ('', '2026-01-02', 'x' * 100, '2026-01-01T10:00:03+00:00'):
                path.write_text(value, encoding='ascii')
                with self.assertRaises(ValueError):
                    dispatch(Schedule('daily'), work, self.fail, clock=lambda: self.now)

    def test_scheduled_tick_during_manual_job_consumed_even_after_release(self):
        with tempfile.TemporaryDirectory() as work:
            schedule = Schedule('daily')
            def tick():
                return dispatch(schedule, work, self.fail, clock=lambda: self.now)
            def active():
                self.assertEqual(tick()['action'], 'busy')
            dispatch(schedule, work, active, manual=True, clock=lambda: self.now - timedelta(minutes=1))
            self.assertEqual(tick()['action'], 'wait')
