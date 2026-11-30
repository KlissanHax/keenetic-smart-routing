import json
import unittest

import export_selection
import report
import review_queue
import static_report


class WorkflowTests(unittest.TestCase):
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
