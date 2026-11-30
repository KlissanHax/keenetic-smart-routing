import unittest

import review_queue


class ReviewQueueTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
