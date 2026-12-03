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
from dashboard import Dashboard


class ConfirmationWorkflowTests(unittest.TestCase):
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
                    self.assertIn('первый — HTTP-отказ; второй — 200', page)
                    self.assertIn('первый — ответ 2xx; второй — 200', page)
                    self.assertIn('Общий адрес назначения: 8.8.8.8', page)
                finally:
                    client.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
                self.assertFalse(thread.is_alive())
