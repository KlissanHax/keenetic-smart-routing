import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import compare_selected
import export_selection
import passive_review
import report
import review_queue
import static_report


class WorkflowTests(unittest.TestCase):
    def test_out_of_order_recovery_is_visible_in_the_review(self):
        bad = {'domain': 'example.com', 'attempts': [{'code': 'tcp_timeout'}]}
        good = {'domain': 'example.com', 'attempts': [{'code': 'ok', 'http_status': 200}]}
        lines = ['2026-12-02 12:00:00 result example.com ' + json.dumps(bad),
                 '2026-12-02 12:01:00 result example.com ' + json.dumps(bad),
                 '2026-12-02 11:59:00 result example.com ' + json.dumps(good)]
        queue = review_queue.make_queue(report.summarize(lines))
        self.assertTrue(queue['candidates'][0]['log_time_order_uncertain'])
        page = static_report.render(queue)
        self.assertIn('порядок времени не подтверждён', page)
        self.assertEqual(export_selection.make_selection(queue, ['example.com']), ['example.com'])

    def test_passive_error_through_explicit_review_and_simulated_comparison(self):
        prefix = '2026-12-02 12:00:00 dns_reply '
        lines = [prefix + 'example.com {"type":"A","response":"NXDOMAIN","query_match":true}',
                 prefix + 'service.ru {"type":"A","response":"NXDOMAIN","query_match":true}']
        observed = review_queue.make_queue(report.summarize(lines))
        self.assertEqual(observed['candidates'], [])
        selected = passive_review.prepare(observed, ['example.com'])
        with self.assertRaises(ValueError):
            passive_review.prepare(observed, ['service.ru'])
        simulated = {'domain': 'example.com', 'automatic_route_change': False,
                     'egress_distinct': True, 'review_hint': 'repeated_difference_review_manually',
                     'target_address': '9.9.9.9',
                     'observations': [{'interface': 'wan', 'egress_stable': True,
                                       'attempts': [{'http_status': 403}, {'http_status': 403}]},
                                      {'interface': 'vpn', 'egress_stable': True,
                                       'attempts': [{'http_status': 200}, {'http_status': 200}]}]}
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(compare_selected.socket, 'SO_BINDTODEVICE', 25, create=True), \
                 patch('compare_selected.socket.if_nametoindex', return_value=1), \
                 patch('compare_selected.measure', return_value=simulated):
                compare_selected.run_selected(selected, ['example.com'], 'wan', 'vpn', directory)
            saved = json.loads(next(Path(directory).glob('*.json')).read_text(encoding='utf-8'))
            review_queue.attach_comparison(selected, saved)
        page = static_report.render(selected)
        self.assertIn('example.com', page)
        self.assertIn('wan: 403', page)
        self.assertIn('vpn: 200', page)
        self.assertIn('проверенный адрес: 9.9.9.9', page)
        self.assertNotIn('service.ru', page)
        self.assertFalse(selected['automatically_approved'])

    def test_observation_through_manual_selection_offline(self):
        record = {"domain": "www.example.com", "attempts": [{"code": "ok", "http_status": 403}],
                  "http": [{"host": "www.example.com", "status": 403}]}
        line = "2026-11-30 12:00:00 result www.example.com " + json.dumps(record)
        queue = review_queue.make_queue(report.summarize([line, line]))
        comparison = {"domain": "www.example.com", "automatic_route_change": False,
                      "egress_distinct": True, "review_hint": "repeated_difference_review_manually",
                      "observations": [{"interface": "wan"}, {"interface": "vpn"}]}
        review_queue.attach_comparison(queue, comparison)
        self.assertEqual(queue["candidates"][0]["decision"], "manual_review_only")
        self.assertEqual(export_selection.make_selection(queue, ["www.example.com"]), ["www.example.com"])
        html = static_report.render(queue)
        self.assertIn("www.example.com", html)
        self.assertIn("Отказ HTTP (403/451): 2", html)
        self.assertIn("Повторяется различие", html)


if __name__ == "__main__":
    unittest.main()
