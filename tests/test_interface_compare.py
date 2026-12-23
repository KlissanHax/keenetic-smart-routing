import subprocess
import sys
import unittest
from unittest.mock import MagicMock, patch

import interface_compare as comparison


class InterfaceComparisonTests(unittest.TestCase):
    @patch('interface_compare.subprocess.Popen')
    def test_cancellation_reaps_the_running_probe_instead_of_waiting_for_its_timeout(self, spawn):
        child = spawn.return_value
        cancelled = MagicMock(side_effect=[False, False, True])
        child.communicate.side_effect = [comparison.subprocess.TimeoutExpired('probe', 1), (b'', b'')]
        with self.assertRaises(InterruptedError):
            comparison.bounded_measure('example.com', 'wan', 'vpn', cancelled=cancelled)
        child.kill.assert_called_once_with()
        self.assertEqual(child.communicate.call_args_list[0].kwargs['timeout'], 1)
        self.assertEqual(child.communicate.call_count, 2)

    def test_running_child_really_exits_on_cancellation(self):
        spawned = []
        real_spawn = subprocess.Popen

        def fake_probe(_command, **kwargs):
            child = real_spawn([sys.executable, '-B', '-c', 'import time; time.sleep(30)'], **kwargs)
            spawned.append(child)
            return child

        def cleanup():
            for child in spawned:
                if child.poll() is None:
                    child.kill()
                    child.communicate()

        self.addCleanup(cleanup)
        cancelled = MagicMock(side_effect=[False, False, True])
        with patch('interface_compare.subprocess.Popen', side_effect=fake_probe):
            with self.assertRaises(InterruptedError):
                comparison.bounded_measure('example.com', 'wan', 'vpn', cancelled=cancelled)
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].poll())

    @patch('interface_compare.socket.if_nametoindex')
    @patch('interface_compare.public_ipv4')
    @patch('interface_compare.egress', side_effect=AssertionError)
    def test_dns_failure_reports_the_scope_before_any_bound_requests(self, _egress, resolve, _index):
        error = comparison.socket.gaierror(comparison.socket.EAI_NONAME, 'private')
        resolve.side_effect = [error]
        with self.assertRaises(comparison.ExitResolutionFailed):
            comparison.measure('example.com', 'wan', 'vpn')
        resolve.side_effect = ['1.1.1.1', error]
        with self.assertRaises(comparison.TargetResolutionFailed):
            comparison.measure('example.com', 'wan', 'vpn')

    @patch('interface_compare.subprocess.Popen')
    def test_bounded_probe_preserves_resolver_failure_without_reading_diagnostics(self, spawn):
        child = spawn.return_value
        child.communicate.return_value = b'', b'private'
        for code, error in comparison.RESOLVER_EXIT_CODES.items():
            child.returncode = code
            with self.assertRaises(error) as caught:
                comparison.bounded_measure('example.com', 'wan', 'vpn')
            self.assertNotIn('private', str(caught.exception))

    @patch.object(comparison.socket, 'SO_BINDTODEVICE', 25, create=True)
    @patch('interface_compare.primary_ipv4', return_value='192.0.2.1')
    @patch('interface_compare.socket.socket')
    @patch('interface_compare.ssl.create_default_context')
    @patch('interface_compare.http.client.HTTPResponse')
    def test_only_exact_challenge_header_is_recorded(self, http, context, factory, primary):
        raw = factory.return_value.__enter__.return_value
        raw.getsockname.return_value = ('192.0.2.1', 12345)
        raw.getsockopt.return_value = b'wan'
        http.return_value.status = 403
        for value, expected in (('challenge', {'browser_challenge': True}), ('', {}),
                                ('challenge, private text', {})):
            http.return_value.getheader.return_value = value
            attempt = {}
            self.assertEqual(comparison.request('wan', 'example.com', '1.1.1.1', attempt=attempt), (403, None))
            self.assertEqual(attempt, expected)
        http.return_value.read.assert_not_called()

    @patch('interface_compare.socket.if_nametoindex', return_value=1)
    @patch('interface_compare.public_ipv4', return_value='1.1.1.1')
    @patch('interface_compare.egress', side_effect=['8.8.8.8', '8.8.8.8', '1.1.1.1', '1.1.1.1'])
    def test_challenge_on_both_paths_stops_retries_per_path(self, _egress, _resolve, _index):
        def challenged(*args, attempt):
            attempt['browser_challenge'] = True
            return 403, None
        with patch('interface_compare.request', side_effect=challenged) as request:
            result = comparison.measure('example.com', 'wan', 'vpn', repeats=3)
        self.assertEqual([call.args[0] for call in request.call_args_list], ['wan', 'vpn'])
        self.assertEqual(result['review_hint'], 'browser_challenge')
        self.assertTrue(all(path['attempts'][0]['browser_challenge'] for path in result['observations']))

    @patch('interface_compare.socket.if_nametoindex', return_value=1)
    @patch('interface_compare.public_ipv4', return_value='1.1.1.1')
    @patch('interface_compare.request', return_value=(429, None))
    @patch('interface_compare.egress', side_effect=['8.8.8.8', '8.8.8.8'])
    def test_rate_limit_stops_further_target_requests(self, _egress, request, _resolve, _index):
        result = comparison.measure('example.com', 'wan', 'vpn', repeats=3)
        self.assertEqual(request.call_count, 1)
        self.assertEqual(result['observations'][0]['attempts'][0]['http_status'], 429)
        self.assertEqual(result['observations'][1]['error'], 'RateLimited')
        self.assertNotEqual(result['review_hint'], 'repeated_difference_review_manually')

    @patch('interface_compare.socket.if_nametoindex', return_value=1)
    @patch('interface_compare.public_ipv4', return_value='1.1.1.1')
    @patch('interface_compare.request', side_effect=[(200, None), (200, None), (429, None)])
    @patch('interface_compare.egress', side_effect=['8.8.8.8', '8.8.8.8', '1.1.1.1', '1.1.1.1'])
    def test_rate_limit_on_second_interface_stops_its_retries(self, _egress, request, _resolve, _index):
        result = comparison.measure('example.com', 'wan', 'vpn', repeats=2)
        self.assertEqual(request.call_count, 3)
        self.assertEqual(result['observations'][1]['attempts'][0]['http_status'], 429)
        self.assertNotEqual(result['review_hint'], 'repeated_difference_review_manually')

    @patch.object(comparison.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("interface_compare.http.client.HTTPResponse")
    @patch("interface_compare.ssl.create_default_context")
    @patch("interface_compare.socket.socket")
    @patch('interface_compare.primary_ipv4', return_value='192.0.2.1')
    def test_socket_is_bound_before_connect(self, primary, socket_factory, context, http_response):
        raw = socket_factory.return_value.__enter__.return_value
        raw.getsockname.return_value = ('192.0.2.1', 12345)
        raw.getsockopt.return_value = b"eth3\0"
        tls = MagicMock()
        context.return_value.wrap_socket.return_value.__enter__.return_value = tls
        http_response.return_value.status = 200
        status, _ = comparison.request("eth3", "example.com", "1.1.1.1")
        self.assertEqual(status, 200)
        raw.setsockopt.assert_called_once_with(comparison.socket.SOL_SOCKET, 25, b"eth3\0")
        raw.connect.assert_called_once_with(("1.1.1.1", 443))
        self.assertEqual(raw.getsockopt.call_count, 2)
        calls = raw.method_calls
        self.assertLess(next(i for i, c in enumerate(calls) if c[0] == "setsockopt"),
                        next(i for i, c in enumerate(calls) if c[0] == "connect"))

    @patch.object(comparison.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("interface_compare.socket.socket")
    def test_binding_failure_never_falls_back_to_unbound_connection(self, socket_factory):
        raw = socket_factory.return_value.__enter__.return_value
        raw.setsockopt.side_effect = PermissionError("not allowed")
        with self.assertRaises(PermissionError):
            comparison.request("eth3", "example.com", "1.1.1.1")
        raw.connect.assert_not_called()

    @patch.object(comparison.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("interface_compare.socket.socket")
    def test_binding_mismatch_blocks_request(self, factory):
        raw = factory.return_value.__enter__.return_value
        for value in (b'', b'eth0\0', b'eth3\0extra', TimeoutError()):
            raw.getsockopt.side_effect = [value]
            with self.assertRaises(comparison.BindingUnverified):
                comparison.request('eth3', 'example.com', '1.1.1.1')
        raw.connect.assert_not_called()

    @patch.object(comparison.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("interface_compare.socket.socket")
    @patch('interface_compare.primary_ipv4', return_value='192.0.2.1')
    def test_lost_binding_invalidates_timeout(self, primary, factory):
        raw = factory.return_value.__enter__.return_value
        raw.getsockname.return_value = ('192.0.2.1', 12345)
        raw.getsockopt.side_effect = [b'eth3', b'']
        raw.connect.side_effect = TimeoutError()
        with self.assertRaises(comparison.BindingUnverified):
            comparison.request('eth3', 'example.com', '1.1.1.1')
        raw.getsockopt.side_effect = [b'eth3', b'eth3']
        with self.assertRaises(TimeoutError):
            comparison.request('eth3', 'example.com', '1.1.1.1')

    @patch.object(comparison.socket, 'SO_BINDTODEVICE', 25, create=True)
    @patch('interface_compare.socket.socket')
    @patch('interface_compare.primary_ipv4', return_value='192.0.2.1')
    def test_unverified_source_invalidates_success_and_timeout(self, primary, factory):
        raw = factory.return_value.__enter__.return_value
        raw.getsockopt.return_value = b'wan'
        for source in ('0.0.0.0', '192.0.2.2'):
            raw.getsockname.return_value = (source, 12345)
            for error in (None, TimeoutError()):
                raw.connect.side_effect = error
                with self.assertRaises(comparison.BindingUnverified) as caught:
                    comparison.request('wan', 'example.com', '1.1.1.1')
                self.assertNotIn(source, str(caught.exception))
        primary.side_effect = OSError()
        with self.assertRaises(comparison.BindingUnverified):
            comparison.verify_source(raw, 'wan')

    def test_redirect_extracts_only_hostname(self):
        self.assertEqual(comparison.redirect_host("last.fm", "https://www.last.fm/music?private=value"), "www.last.fm")
        self.assertEqual(comparison.redirect_host("last.fm", "/music?private=value"), "last.fm")
        self.assertIsNone(comparison.redirect_host("last.fm", "https://user:password@example.com/"))

    @patch('interface_compare.socket.if_nametoindex', return_value=1)
    @patch('interface_compare.public_ipv4', return_value='1.1.1.1')
    @patch('interface_compare.request', side_effect=comparison.BindingUnverified())
    @patch('interface_compare.egress', return_value='8.8.8.8')
    def test_invalid_binding_is_inconclusive_and_visible(self, egress, request, resolve, index):
        from static_report import comparison_text
        from confirmation import evaluate
        data = comparison.measure('example.com', 'wan', 'vpn')
        self.assertEqual(request.call_count, 2)
        self.assertIsNone(data['egress_distinct'])
        self.assertIn('Привязку соединения', comparison_text(data))
        self.assertEqual(evaluate([data], 300, data['started_at'], 3600)['state'], 'inconclusive')

    def test_report_flags_shared_or_changing_exit(self):
        from static_report import comparison_text
        data = dict(observations=[dict(egress_stable=True), dict(egress_stable=True)], egress_distinct=False)
        self.assertIn('один внешний IP', comparison_text(data))
        data['observations'][0]['egress_stable'] = False
        self.assertIn('IP изменился', comparison_text(data))
        data['observations'][0]['egress_stable'] = True
        data['egress_distinct'] = True
        self.assertIn('Маршрут к сайту отдельно не подтверждён', comparison_text(data))
        self.assertIsNone(comparison.redirect_host("last.fm", "javascript:alert(1)"))

    @patch("interface_compare.socket.if_nametoindex", return_value=1)
    @patch("interface_compare.public_ipv4", return_value="1.1.1.1")
    @patch("interface_compare.request", return_value=(403, None))
    @patch("interface_compare.egress", side_effect=["8.8.8.8", "8.8.8.8", "1.1.1.1", "1.1.1.1"])
    def test_compares_interfaces_without_storing_egress_ip(self, _egress, _request, _resolve, _index):
        result = comparison.measure("example.com", "eth3", "nwg0")
        self.assertIn('started_at', result)
        self.assertTrue(result["egress_distinct"])
        self.assertTrue(all(isinstance(a['elapsed_ms'], int) and a['elapsed_ms'] >= 0
                            for observation in result['observations'] for a in observation['attempts']))
        self.assertEqual([[a["http_status"] for a in x["attempts"]] for x in result["observations"]], [[403, 403], [403, 403]])
        self.assertNotIn("8.8.8.8", str(result))
        self.assertEqual(result["dns_route"], "system_default_unverified")

    def test_rejects_duplicate_interface(self):
        with self.assertRaises(ValueError):
            comparison.measure("example.com", "eth3", "eth3")

    @patch("interface_compare.socket.if_nametoindex", return_value=1)
    @patch("interface_compare.public_ipv4")
    def test_malformed_names_never_trigger_dns(self, resolve, _index):
        for name in ("..example.com", "example.com..", "-bad.example", "example.com/path"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                comparison.measure(name, "eth3", "nwg0")
        resolve.assert_not_called()

    @patch('interface_compare.socket.if_nametoindex', return_value=1)
    @patch('interface_compare.public_ipv4')
    def test_ru_never_triggers_a_vpn_comparison(self, resolve, _index):
        for domain in ('example.ru', 'service.EXAMPLE.RU.'):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                comparison.measure(domain, 'wan', 'vpn')
        resolve.assert_not_called()

    @patch('interface_compare.socket.if_nametoindex', return_value=1)
    @patch('interface_compare.public_ipv4')
    def test_onion_never_triggers_ordinary_dns(self, resolve, _index):
        for domain in ('hidden.onion', 'sub.HIDDEN.ONION.'):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                comparison.measure(domain, 'wan', 'vpn')
        resolve.assert_not_called()

    @patch("interface_compare.socket.if_nametoindex", return_value=1)
    @patch("interface_compare.public_ipv4", return_value="1.1.1.1")
    @patch("interface_compare.request", return_value=(200, None))
    @patch("interface_compare.egress", side_effect=["8.8.8.8", "1.1.1.1", "8.8.8.8", "8.8.8.8"])
    def test_unstable_egress_not_claimed_distinct(self, _egress, _request, _resolve, _index):
        result = comparison.measure("example.com", "eth3", "nwg0")
        self.assertFalse(result["observations"][0]["egress_stable"])
        self.assertIsNone(result["egress_distinct"])

    def test_non_public_target_rejected_before_socket(self):
        for address in ("192.168.1.1", "224.0.0.1", "239.1.2.3", "2001:4860:4860::8888"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                comparison.request("eth3", "example.com", address)

    @patch('interface_compare.socket.getaddrinfo')
    def test_dns_multicast_result_is_rejected(self, resolve):
        resolve.return_value = [(None, None, None, None, ('224.0.0.1', 443))]
        with self.assertRaises(ValueError):
            comparison.public_ipv4('example.com')

    @patch('interface_compare.socket.getaddrinfo')
    def test_dns_address_overflow_never_returns_a_truncated_target(self, resolve):
        resolve.return_value = [(None, None, None, None, ('8.8.8.%d' % n, 443)) for n in range(65)]
        with self.assertRaises(ValueError):
            comparison.public_ipv4('example.com')

    @patch('interface_compare.socket.getaddrinfo')
    def test_dns_address_limit_allows_64_distinct_and_duplicates(self, resolve):
        records = [(None, None, None, None, ('8.8.8.%d' % n, 443)) for n in range(1, 65)]
        resolve.return_value = records + [records[0]] * 100
        self.assertEqual(comparison.public_ipv4('example.com'), '8.8.8.1')

    @patch('interface_compare.socket.if_nametoindex', return_value=1)
    @patch('interface_compare.public_ipv4', return_value='8.8.8.8')
    @patch('interface_compare.request', return_value=(200, None))
    @patch('interface_compare.egress', side_effect=['8.8.8.8', '8.8.8.8', '1.1.1.1', '1.1.1.1'])
    def test_explicit_destination_is_used_for_both_paths(self, _egress, request, resolve, _index):
        result = comparison.measure('example.com', 'wan', 'vpn', target_address='9.9.9.9')
        self.assertEqual(result['target_address'], '9.9.9.9')
        self.assertEqual(result['dns_route'], 'target_address_explicit')
        self.assertEqual(resolve.call_count, 1)  # Only the egress service needs DNS.
        self.assertTrue(all(call.args[2] == '9.9.9.9' for call in request.call_args_list))

    @patch('interface_compare.socket.if_nametoindex', return_value=1)
    @patch('interface_compare.public_ipv4')
    def test_explicit_nonpublic_address_rejected_before_dns(self, resolve, _index):
        for address in ('192.168.1.1', '127.0.0.1', '224.0.0.1', '::1', 'bad'):
            with self.subTest(address=address), self.assertRaises(ValueError):
                comparison.measure('example.com', 'wan', 'vpn', target_address=address)
        resolve.assert_not_called()

    @patch("interface_compare.socket.if_nametoindex", return_value=1)
    @patch("interface_compare.public_ipv4", return_value="1.1.1.1")
    @patch("interface_compare.request", side_effect=[(403, None), OSError("timeout"), (200, None), (200, None)])
    @patch("interface_compare.egress", side_effect=["8.8.8.8", "8.8.8.8", "1.1.1.1", "1.1.1.1"])
    def test_inconsistent_attempts_remain_visible(self, _egress, _request, _resolve, _index):
        result = comparison.measure("example.com", "eth3", "nwg0")
        attempts = result["observations"][0]["attempts"]
        self.assertEqual(attempts[0]['http_status'], 403)
        self.assertEqual(attempts[1]['error'], 'OSError')
        self.assertTrue(all(isinstance(item['elapsed_ms'], int) and item['elapsed_ms'] >= 0 for item in attempts))
        self.assertEqual(result["review_hint"], "inconsistent_or_incomplete")

    def test_review_hint_requires_repeated_denial_and_success(self):
        observations = [{"egress_stable": True, "attempts": [{"http_status": 403}, {"http_status": 403}]},
                        {"egress_stable": True, "attempts": [{"http_status": 200}, {"http_status": 200}]}]
        self.assertEqual(comparison.review_hint(observations, True), "repeated_difference_review_manually")
        self.assertEqual(comparison.review_hint(observations, False), "insufficient_evidence")
        observations[0]["attempts"].pop()
        self.assertEqual(comparison.review_hint(observations, True), "insufficient_evidence")

    def test_redirect_needs_separate_check(self):
        attempt = {"http_status": 301, "redirect_host": "www.last.fm"}
        observations = [{"egress_stable": True, "attempts": [attempt, attempt]},
                        {"egress_stable": True, "attempts": [attempt, attempt]}]
        self.assertEqual(comparison.review_hint(observations, True), "redirect_requires_separate_check")


if __name__ == "__main__":
    unittest.main()
