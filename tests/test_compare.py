import unittest

import compare
import report


class CompareTests(unittest.TestCase):
    def test_differences_do_not_verify_egress_or_trigger_routes(self):
        first = {"domain": "example.com", "route": "direct", "attempts": [{"code": "tcp_timeout"}]}
        second = {"domain": "example.com", "route": "vpn", "attempts": [{"code": "ok", "http_status": 200}]}
        result = compare.compare(first, second)
        self.assertEqual(result["first"]["observation"], "tcp_error")
        self.assertEqual(result["second"]["observation"], "responded")
        self.assertFalse(result["routes_independently_verified"])
        self.assertFalse(result["automatic_routing_recommendation"])

    def test_different_domains_cannot_be_compared(self):
        with self.assertRaises(ValueError):
            compare.compare({"domain": "example.com"}, {"domain": "example.net"})

    def test_unfollowed_redirect_is_not_counted_as_success(self):
        result = {"attempts": [{"code": "ok", "http_status": 301}],
                  "http": [{"host": "different.example", "error": "cross_domain_redirect_not_followed"}]}
        self.assertEqual(report.verdict(result), "http_redirect_or_probe_incomplete")


if __name__ == "__main__":
    unittest.main()
