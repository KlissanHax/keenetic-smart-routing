import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import review_queue


class ReviewQueueTests(unittest.TestCase):
    def test_old_or_unordered_log_is_not_assumed_chronological(self):
        for marker in (True, None):
            item = {'domain': 'example.com', 'last': 'time', 'counts': {'tcp_error': 2}}
            if marker is not None:
                item['log_time_order_uncertain'] = marker
            queue = review_queue.make_queue({'domains': [item], 'invalid_results': 0})
            self.assertTrue(queue['candidates'][0]['log_time_order_uncertain'])

    def test_onion_names_are_not_vpn_review_candidates(self):
        summary = {'domains': [{'domain': name, 'last': 'time', 'counts': {'tcp_error': 2}}
                               for name in ('hidden.onion', 'sub.HIDDEN.ONION.', 'onion.example.com')],
                   'invalid_results': 0}
        queue = review_queue.make_queue(summary)
        self.assertEqual([item['domain'] for item in queue['candidates']], ['onion.example.com'])

    def test_comparison_timestamp_is_retained_and_bounded(self):
        queue = {"candidates": [{"domain": "example.com"}]}
        comparison = {"domain": "example.com", "observations": [], "automatic_route_change": False,
                      "started_at": "2026-12-02T17:00:00+00:00"}
        review_queue.attach_comparison(queue, comparison)
        self.assertEqual(queue['candidates'][0]['comparison']['started_at'], comparison['started_at'])
        for invalid in ('x' * 41, 'yesterday', '2026-12-02T17:00:00'):
            comparison['started_at'] = invalid
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                review_queue.attach_comparison({"candidates": [{"domain": "example.com"}]}, comparison)

    def test_batch_with_invalid_later_target_leaves_queue_unchanged(self):
        queue = {"candidates": [{"domain": "one.example"}, {"domain": "two.example"}]}
        original = json.loads(json.dumps(queue))
        comparisons = [
            {"domain": "one.example", "observations": [], "automatic_route_change": False},
            {"domain": "two.example", "observations": [], "automatic_route_change": False,
             "target_address": "127.0.0.1"},
        ]
        with self.assertRaises(ValueError):
            review_queue.attach_available(queue, comparisons)
        self.assertEqual(queue, original)

    def test_cli_rejects_oversized_comparison(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / 'observer.log'
            log.write_text('2026-11-30 12:00:00 result one.example tcp_timeout\n', encoding='utf-8')
            comparison = root / 'comparison.json'
            comparison.write_bytes(b' ' * (128 * 1024 + 1))
            result = subprocess.run([sys.executable, 'review_queue.py', str(log), '--minimum', '1',
                                     '--comparison', str(comparison)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b'')

    def test_cli_attaches_multiple_comparison_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "observer.log"
            domains = ("one.example", "two.example")
            with log.open("w", encoding="utf-8") as f:
                for domain in domains:
                    f.write("2026-11-30 12:00:00 result " + domain + " tcp_timeout\n")
            paths = []
            for index, domain in enumerate(domains):
                path = root / (str(index) + ".json")
                path.write_text(json.dumps({"domain": domain, "observations": [], "automatic_route_change": False}), encoding="utf-8")
                paths.append(path)
            result = subprocess.run([sys.executable, "review_queue.py", str(log), "--minimum", "1",
                                     "--comparison", str(paths[0]), "--comparison", str(paths[1])],
                                    check=True, capture_output=True, text=True, encoding="utf-8")
            queue = json.loads(result.stdout)
            self.assertEqual(len(queue["candidates"]), 2)
            self.assertTrue(all("comparison" in entry for entry in queue["candidates"]))

    def test_ru_domains_are_excluded_from_vpn_queue(self):
        summary = {"domains": [{"domain": n, "last": "time", "counts": {"tcp_error": 2}}
                               for n in ("example.ru", "API.EXAMPLE.RU.", "example.ru.com", "example.com")],
                   "invalid_results": 0}
        names = {item["domain"] for item in review_queue.make_queue(summary)["candidates"]}
        self.assertEqual(names, {"example.ru.com", "example.com"})

    def test_repeated_issues_and_successes_are_shown_for_review(self):
        summary = {"domains": [{"domain": "example.com", "last": "time",
                                "counts": {"tcp_error": 2, "responded": 1}},
                               {"domain": "once.example", "last": "time", "counts": {"tcp_error": 1}}],
                   "invalid_results": 0}
        result = review_queue.make_queue(summary)
        self.assertEqual(len(result["candidates"]), 1)
        item = result["candidates"][0]
        self.assertEqual(item["decision"], "manual_review_only")
        self.assertEqual(item["all_results"]["responded"], 1)

    def test_invalid_minimum_and_empty_results(self):
        summary = {"domains": [], "invalid_results": 1}
        self.assertEqual(review_queue.make_queue(summary)["candidates"], [])
        with self.assertRaises(ValueError):
            review_queue.make_queue(summary, 0)

    def test_saved_comparison_never_creates_or_approves_candidate(self):
        summary = {"domains": [{"domain": "example.com", "last": "time", "counts": {"tcp_error": 2}}],
                   "invalid_results": 0}
        queue = review_queue.make_queue(summary)
        comparison = {"domain": "example.com", "observations": [], "automatic_route_change": False,
                      "review_hint": "repeated_difference_review_manually", "egress_distinct": True}
        result = review_queue.attach_comparison(queue, comparison)
        self.assertEqual(result["candidates"][0]["decision"], "manual_review_only")
        self.assertEqual(result["candidates"][0]["comparison"]["source"], "saved_file_not_independently_verified")
        comparison["domain"] = "other.example"
        with self.assertRaises(ValueError):
            review_queue.attach_comparison(queue, comparison)

    def test_comparison_without_safety_metadata_rejected(self):
        with self.assertRaises(ValueError):
            review_queue.attach_comparison({"candidates": []}, {"domain": "example.com"})

    def test_comparison_target_is_retained_and_must_be_public(self):
        queue = {"candidates": [{"domain": "example.com"}]}
        comparison = {"domain": "example.com", "observations": [], "automatic_route_change": False,
                      "target_address": "9.9.9.9", "dns_route": "target_address_explicit"}
        review_queue.attach_comparison(queue, comparison)
        self.assertEqual(queue['candidates'][0]['comparison']['target_address'], '9.9.9.9')
        self.assertEqual(queue['candidates'][0]['comparison']['dns_route'], 'target_address_explicit')
        comparison['target_address'] = '127.0.0.1'
        with self.assertRaises(ValueError):
            review_queue.attach_comparison({"candidates": [{"domain": "example.com"}]}, comparison)
        comparison['target_address'] = None
        with self.assertRaises(ValueError):
            review_queue.attach_comparison({"candidates": [{"domain": "example.com"}]}, comparison)

    def test_old_ru_queue_cannot_receive_comparison(self):
        queue = {"candidates": [{"domain": "example.ru"}]}
        comparison = {"domain": "example.ru", "observations": [], "automatic_route_change": False}
        with self.assertRaises(ValueError):
            review_queue.attach_comparison(queue, comparison)

    def test_duplicate_comparison_is_not_silently_overwritten(self):
        queue = {"candidates": [{"domain": "example.com"}]}
        comparison = {"domain": "example.com", "observations": [], "automatic_route_change": False}
        review_queue.attach_comparison(queue, comparison)
        with self.assertRaises(ValueError):
            review_queue.attach_comparison(queue, comparison)


if __name__ == "__main__":
    unittest.main()
