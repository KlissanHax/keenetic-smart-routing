from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from audit_schedule import Schedule
from audit_session import AuditSession, calendar_summary, panel
from dashboard import schedule_preview


class SessionCalendarTests(unittest.TestCase):
    def test_month_end_preview_and_closed_session(self):
        now = datetime(2026, 1, 31, 23, 45, 37, tzinfo=timezone.utc)
        calendar = Schedule('monthly', '23:45', 'UTC', 31)
        page = calendar_summary(calendar, now.replace(second=0), None, 'ready', now)
        self.assertIn('Ежемесячно, 31-го числа в 23:45 (UTC)', page)
        for date in ('31.01.2026', '28.02.2026', '31.03.2026'):
            self.assertIn(date, page)
        self.assertNotIn('<ol>', calendar_summary(calendar, None, None, 'stopped', now))

    def test_elapsed_slot_is_not_displayed_as_upcoming_after_pause(self):
        now = datetime(2026, 12, 21, 12, 29, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            root.chmod(0o700)
            source = root / 'snapshot.json'
            source.write_text(json.dumps(dict(created_at=now.isoformat(), network_changes=False,
                groups=[dict(name='vpn', entries=['news.example'], excluded_entries=[], routes=[])])))
            calendar = root / 'weekly.json'
            calendar.write_text(schedule_preview('frequency=weekly&weekday=1&at=12%3A30', now, download=True))
            session = AuditSession(source, root, ['vpn'], 'first', 'second', calendar=calendar, clock=lambda: now)
            with patch('audit_session.validate_interfaces'):
                session.arm(session.digest)
            session.state = 'paused'
            now += timedelta(minutes=2)
            with patch.object(session, '_plan', side_effect=AssertionError):
                self.assertTrue(session.tick())
                page = panel(session, session.manual['job']['snapshot'])
            self.assertIn('Еженедельно, пн в 12:30 (UTC)', page)
            self.assertIn('Пропущен запуск 21.12.2026 12:30 — очередь на паузе', page)
            self.assertIn('28.12.2026 12:30 +0000</summary>', page)
            self.assertNotIn('<li>21.12.2026', page)
            self.assertIn('для следующего сеанса', page)
            self.assertFalse((root / 'last-slot.utc').exists())

    def test_independent_ticks_display_a_missed_minute(self):
        # A late tick after days of sleep must not show a stale slot as upcoming.
        now = datetime(2026, 12, 23, 8, 2, tzinfo=timezone.utc)
        old = now - timedelta(days=2)
        page = calendar_summary(Schedule('daily', '08:00'), old, None, 'ready', now)
        self.assertIn('24.12.2026 08:00 +0000</summary>', page)
        self.assertNotIn('21.12.2026', page)
