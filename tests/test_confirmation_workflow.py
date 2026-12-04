import base64
from datetime import datetime, timedelta, timezone
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from confirmation_runner import run
from confirmation_history import combine
from dashboard import Dashboard, read_confirmation
from import_plan import plan


class ConfirmationWorkflowTests(unittest.TestCase):
    def test_separate_series_cannot_hide_recent_recovery_from_plan_or_panel(self):
        now = datetime.now(timezone.utc)
        def comparison(minutes, status):
            return {'domain': 'example.com', 'started_at': (now - timedelta(minutes=minutes)).isoformat(),
                    'target_address': '8.8.8.8', 'automatic_route_change': False, 'egress_distinct': True,
                    'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': status}]},
                                     {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': 200}]}]}
        def series(*items):
            return {'review': {'network_changes': False, 'automatically_approved': False, 'blocking_confirmed': False},
                    'comparisons': list(items), 'network_changes': False, 'automatically_approved': False, 'error_type': None,
                    'context_label': 'home'}
        old = series(comparison(12, 200))
        new = series(comparison(6, 403), comparison(1, 403))
        history = combine([old, new], 300, 3600, now.isoformat())
        queue = {'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only'}]}
        snapshot = {'created_at': 'synthetic', 'network_changes': False,
                    'groups': [{'name': 'vpn', 'entries': [], 'excluded_entries': [], 'routes': []}]}
        result = plan(queue, snapshot, 'vpn', ['example.com'], 300, history, now=now.isoformat())
        self.assertEqual(result['confirmation_review']['state'], 'inconclusive')
        self.assertFalse(result['automatically_approved'])
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / 'history.json'
            report.write_text(json.dumps(history), encoding='utf-8')
            self.assertEqual(read_confirmation(report)['state'], 'inconclusive')
        self.assertFalse(history['network_changes'])

    def test_synthetic_recovery_is_visible_without_route_changes(self):
        base = datetime.now(timezone.utc) - timedelta(minutes=3)
        ticks, calls = [0.0], []

        def probe(domain, first, second):
            calls.append(1)
            return {'domain': domain, 'started_at': (base + timedelta(seconds=ticks[0])).isoformat(),
                    'target_address': '8.8.8.8', 'automatic_route_change': False, 'egress_distinct': True,
                    'observations': [{'interface': first, 'egress_stable': True,
                                      'attempts': [{'http_status': 403 if len(calls) == 1 else 200}]},
                                     {'interface': second, 'egress_stable': True,
                                      'attempts': [{'http_status': 200}]}]}

        with patch('confirmation_runner.validate_interfaces'):
            result = run('example.com', 'wan', 'vpn', 60, 600, probe=probe,
                         clock=lambda: ticks[0], sleep=lambda value: ticks.__setitem__(0, ticks[0] + value),
                         utcnow=lambda: base + timedelta(seconds=ticks[0]))
        self.assertEqual(result['review']['state'], 'first_interface_root_responded_latest')
        self.assertEqual(len(calls), 2)
        self.assertFalse(result['network_changes'])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            queue, review = root / 'queue.json', root / 'review.json'
            queue.write_text(json.dumps({'candidates': []}), encoding='utf-8')
            review.write_text(json.dumps(result), encoding='utf-8')
            server = Dashboard(queue, confirmation_path=review)
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
            thread.start()
            try:
                token = base64.b64encode(('viewer:' + server.password).encode('ascii')).decode('ascii')
                client = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                try:
                    client.request('GET', '/', headers={'Authorization': 'Basic ' + token})
                    response = client.getresponse()
                    page = response.read().decode('utf-8')
                    self.assertEqual(response.status, 200)
                    self.assertIn('Последний запрос через первый интерфейс получил ответ 2xx', page)
                    self.assertIn('первый — HTTP-отказ (403); второй — 200', page)
                    self.assertIn('первый — ответ 2xx (200); второй — 200', page)
                    self.assertIn('Общий адрес назначения: 8.8.8.8', page)
                finally:
                    client.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
                self.assertFalse(thread.is_alive())
