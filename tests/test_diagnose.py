import socket
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import diagnose
from core.testers import probe as core_probe


class DiagnoseTests(unittest.TestCase):
    def test_large_dns_answer_is_inconclusive_and_skips_active_probe(self):
        records = [(None, None, None, None, ('8.8.8.%d' % n, 443)) for n in range(65)]
        with patch('diagnose.socket.getaddrinfo', return_value=records), patch('diagnose.probe_domain') as probe:
            result = diagnose.diagnose('example.com')
        self.assertEqual(result['attempts'][0]['code'], 'too_many_dns_addresses')
        self.assertEqual(result['dns']['addresses'], [])
        probe.assert_not_called()

    def test_dns_limit_counts_distinct_addresses_not_duplicate_records(self):
        records = [(None, None, None, None, ('8.8.8.%d' % n, 443)) for n in range(64)]
        records.extend([records[0]] * 100)
        with patch('diagnose.socket.getaddrinfo', return_value=records):
            result = diagnose.resolve('example.com')
        self.assertIsNone(result['error'])
        self.assertEqual(len(result['addresses']), 64)

    def test_core_probe_does_not_call_large_dns_answer_a_block(self):
        records = [(None, None, None, None, ('8.8.8.%d' % n, 443)) for n in range(65)]
        with patch('core.testers.probe.socket.getaddrinfo', return_value=records), \
             patch('core.testers.probe.probe_mark.create_connection') as connect:
            result = core_probe.probe_domain('example.com')
        self.assertEqual(result.code, 'too_many_dns_addresses')
        connect.assert_not_called()

    @patch('diagnose.resolve')
    @patch('diagnose.probe_domain')
    def test_ru_and_local_names_are_rejected_before_network(self, probe, resolve):
        for name in ('example.ru', 'router.local', '192.168.1.1', 'hidden.ONION.'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                diagnose.diagnose(name)
        resolve.assert_not_called()
        probe.assert_not_called()

    def test_partial_status_line_not_treated_as_complete(self):
        self.assertEqual(core_probe._response_status(b"HTTP/1.1 403 Forbidden"), "")
        self.assertEqual(core_probe._response_status(b"HTTP/1.1 403 Forbidden\r\nX: y\r\n"), "HTTP/1.1 403 Forbidden")
        self.assertEqual(core_probe._response_status(b"HTTP/no nonsense\r\n"), "")
        self.assertEqual(core_probe._response_status(b"HTTP/1.1 999 unexpected\r\n"), "")
        self.assertEqual(core_probe._response_status(b"HTTP/1.1 103 Early Hints\r\n"), "")

    @patch("core.testers.probe._resolve", return_value=["1.1.1.1"])
    @patch("core.testers.probe.probe_mark.create_connection")
    @patch("core.testers.probe._ssl_context")
    def test_probe_preserves_403_if_body_times_out(self, context, connect, _resolve):
        tls = Mock()
        tls.version.return_value = "TLSv1.3"
        tls.recv.side_effect = [b"HTTP/1.1 403 Forbidden\r\nContent-Length: 50\r\n\r\n", socket.timeout()]
        context.return_value.wrap_socket.return_value = tls
        result = core_probe.probe_domain("example.com")
        self.assertIn("HTTP/1.1 403", result.detail)
        self.assertNotEqual(result.code, "ok")

    @patch("core.testers.probe.time.monotonic", side_effect=[0, 0, 9, 9, 9])
    @patch("core.testers.probe._resolve", return_value=["1.1.1.1"])
    @patch("core.testers.probe.probe_mark.create_connection")
    @patch("core.testers.probe._ssl_context")
    def test_overall_body_deadline_stops_stalled_worker(self, context, connect, _resolve, _clock):
        tls = Mock()
        tls.version.return_value = "TLSv1.3"
        context.return_value.wrap_socket.return_value = tls
        result = core_probe.probe_domain("example.com", timeout=4)
        self.assertNotEqual(result.code, "ok")
        tls.recv.assert_not_called()

    @patch("diagnose.fetch_redirects", return_value=[])
    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": ["1.1.1.1"], "error": None})
    @patch("diagnose.probe_domain")
    def test_http_status_is_preserved_even_if_body_read_times_out(self, probe, _resolve, _sleep, _redirects):
        probe.return_value = SimpleNamespace(code="http_timeout", detail="read timeout; HTTP/1.1 403 Forbidden", connected_ip="1.1.1.1", ok=False)
        result = diagnose.diagnose("example.com")
        self.assertEqual(result["attempts"][0]["http_status"], 403)

    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": ["1.1.1.1"], "error": None})
    @patch("diagnose.probe_domain")
    def test_bad_certificate_does_not_assert_interception(self, probe, _resolve, _sleep):
        probe.return_value = SimpleNamespace(code="tls_mitm", detail="Unknown CA (possible MITM)", connected_ip="1.1.1.1", ok=False)
        result = diagnose.diagnose("example.com")
        self.assertEqual(result["attempts"][0]["code"], "tls_certificate_error")
        self.assertNotIn("MITM", result["attempts"][0]["detail"])

    @patch("core.testers.probe.probe_mark.create_connection")
    @patch("core.testers.probe._resolve", return_value=["192.168.1.1"])
    def test_private_destination_is_not_probed(self, _resolve, connect):
        result = core_probe.probe_domain("router.example")
        self.assertEqual(result.code, "non_public_destination")
        connect.assert_not_called()

    @patch("core.testers.probe.probe_mark.create_connection")
    @patch("core.testers.probe._resolve", return_value=["224.0.0.1"])
    def test_multicast_destination_is_not_probed(self, _resolve, connect):
        result = core_probe.probe_domain("example.com")
        self.assertEqual(result.code, "non_public_destination")
        connect.assert_not_called()

    @patch("diagnose.resolve", return_value={"addresses": ["192.168.1.1"], "error": None})
    @patch("diagnose.socket.create_connection")
    def test_redirect_probe_rejects_private_addresses(self, connect, _resolve):
        result = diagnose.fetch_redirects("example.com")
        self.assertEqual(result[0]["error"], "non_public_or_unresolved")
        connect.assert_not_called()

    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": [], "error": {"code": socket.EAI_NONAME}})
    @patch("diagnose.probe_domain")
    def test_nonexistent_name_is_not_called_a_block(self, probe, _resolve, _sleep):
        probe.return_value = SimpleNamespace(code="dns_block", detail="not found", connected_ip="", ok=False)
        result = diagnose.diagnose("missing.example")
        self.assertEqual([x["code"] for x in result["attempts"]], ["dns_name_unresolved"] * 2)

    @patch("diagnose.fetch_redirects", return_value=[{"host": "example.com", "status": 403}])
    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": ["1.1.1.1"], "error": None})
    @patch("diagnose.probe_domain")
    def test_http_403_is_recorded_and_retried(self, probe, _resolve, _sleep, redirects):
        probe.return_value = SimpleNamespace(code="ok", detail="TLSv1.3, HTTP/1.1 403 Forbidden", connected_ip="1.1.1.1", ok=True)
        result = diagnose.diagnose("example.com")
        self.assertEqual(len(result["attempts"]), 2)
        self.assertEqual(result["attempts"][0]["http_status"], 403)
        self.assertEqual(result["attempts"][0]["code"], "http_error_status")
        self.assertEqual(result["http"][0]["status"], 403)
        redirects.assert_called_once()

    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": ["1.1.1.1"], "error": None})
    @patch("diagnose.probe_domain")
    def test_server_error_is_not_a_success_or_blocking_proof(self, probe, _resolve, _sleep):
        probe.return_value = SimpleNamespace(code="ok", detail="HTTP/1.1 503 Service Unavailable", connected_ip="1.1.1.1", ok=True)
        result = diagnose.diagnose("example.com")
        self.assertEqual([x["code"] for x in result["attempts"]], ["http_error_status"] * 2)
        self.assertEqual(result["attempts"][0]["http_status"], 503)
        self.assertIn("not proof", result["note"])

    @patch("diagnose.time.sleep")
    @patch("diagnose.resolve", return_value={"addresses": ["1.1.1.1"], "error": None})
    @patch("diagnose.probe_domain")
    def test_rate_limit_stops_retries_without_concluding_block(self, probe, _resolve, sleep):
        probe.return_value = SimpleNamespace(code="ok", detail="HTTP/1.1 429 Too Many Requests", connected_ip="1.1.1.1", ok=True)
        result = diagnose.diagnose("example.com")
        self.assertEqual(len(result["attempts"]), 1)
        self.assertEqual(result["attempts"][0]["code"], "http_error_status")
        self.assertEqual(result["attempts"][0]["http_status"], 429)
        self.assertIn("not proof", result["note"])
        probe.assert_called_once()
        sleep.assert_not_called()

    @patch('diagnose.fetch_redirects')
    @patch('diagnose.time.sleep')
    @patch('diagnose.resolve', return_value={'addresses': ['1.1.1.1'], 'error': None})
    @patch('diagnose.probe_domain')
    def test_rate_limit_after_denial_does_not_fetch_redirects(self, probe, _resolve, _sleep, redirects):
        probe.side_effect = [SimpleNamespace(code='ok', detail='HTTP/1.1 403 Forbidden', connected_ip='1.1.1.1', ok=True),
                             SimpleNamespace(code='ok', detail='HTTP/1.1 429 Too Many Requests', connected_ip='1.1.1.1', ok=True)]
        result = diagnose.diagnose('example.com')
        self.assertEqual([item['http_status'] for item in result['attempts']], [403, 429])
        self.assertEqual(result['http'], [])
        redirects.assert_not_called()


if __name__ == "__main__":
    unittest.main()
