import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import static_report


class StaticReportTests(unittest.TestCase):
    def test_inconsistent_http_results_are_labeled_for_review(self):
        queue = {'candidates': [{'domain': 'example.com', 'all_results': {'http_mixed_results': 1},
                                 'last_attempt_http_status': 200}]}
        page = static_report.render(queue)
        self.assertIn('Разные ответы HTTP в одной проверке', page)
        self.assertIn('последняя основная попытка в записи: HTTP 200', page)

    def test_rate_limit_explains_why_second_interface_was_skipped(self):
        comparison = {'observations': [{'interface': 'wan', 'attempts': [{'http_status': 429}]},
                                       {'interface': 'vpn', 'error': 'RateLimited'}]}
        self.assertIn('vpn: пропущен после ответа 429', static_report.comparison_text(comparison))
        comparison['observations'][0]['attempts'][0]['http_status'] = 200
        self.assertNotIn('пропущен после ответа 429', static_report.comparison_text(comparison))

    def test_confirmation_evidence_display_is_bounded(self):
        evidence = [{'started_at': '2026-12-03T10:00:00+00:00', 'first_outcome': 'http_denied',
                     'second_statuses': [200], 'egress_distinct': None} for _ in range(25)]
        confirmation = {'domain': 'example.com', 'state': 'inconclusive', 'first_interface': 'wan',
                        'second_interface': 'vpn', 'comparison_count': 25,
                        'latest_started_at': '2026-12-03T10:00:00+00:00', 'evidence': evidence}
        page = static_report.render({'candidates': []}, confirmation=confirmation)
        self.assertIn('Показаны только первые 20 записей', page)
        self.assertIn('контрольные выходы — не определены', page)

    def test_confirmation_evidence_explains_connection_errors(self):
        evidence = [{'started_at': '2026-12-03T10:00:00+00:00', 'first_outcome': 'transport_error',
                     'first_error_types': ['TimeoutError', 'ConnectionResetError'],
                     'second_statuses': [200], 'egress_distinct': True}]
        confirmation = {'domain': 'example.com', 'state': 'inconclusive', 'first_interface': 'wan',
                        'second_interface': 'vpn', 'comparison_count': 1,
                        'latest_started_at': '2026-12-03T10:00:00+00:00', 'evidence': evidence}
        page = static_report.render({'candidates': []}, confirmation=confirmation)
        self.assertIn('ошибка соединения (тайм-аут, сброс соединения)', page)

    def test_control_token_is_never_rendered_in_recent_events(self):
        secret = 'a' * 32
        line = '2026-12-02 12:00:00 started - {"control_token":"' + secret + '"}'
        page = static_report.render({'candidates': []}, live=True, recent_events=[line])
        self.assertNotIn(secret, page)
        self.assertIn('служебная запись управления скрыта', page)

    def test_large_queue_is_visibly_limited_and_search_still_works(self):
        queue = {'candidates': [{'domain': 'd%d.example' % n} for n in range(1001)]}
        page = static_report.render(queue, live=True)
        self.assertIn('первые 1000 совпадений', page)
        self.assertNotIn('d1000.example', page)
        self.assertIn('d1000.example', static_report.render(queue, live=True, search='d1000.example'))

    def test_oversized_text_is_visibly_truncated(self):
        queue = {'candidates': [{'domain': 'x' * 5000}]}
        self.assertIn('(обрезано)', static_report.render(queue))

    def test_demo_file_is_visibly_marked(self):
        demo = json.loads(Path('examples/demo-queue.json').read_text(encoding='utf-8'))
        page = static_report.render(demo)
        self.assertIn('Демонстрация: все данные вымышлены', page)
        self.assertIn('example.com', page)
        self.assertNotIn('/selection', static_report.render(demo, live=True))

    def test_cli_rejects_oversized_queue_without_creating_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'queue.json'
            output = Path(directory) / 'report.html'
            path.write_bytes(b' ' * (5 * 1024 * 1024 + 1))
            result = subprocess.run([sys.executable, 'static_report.py', str(path), '--out', str(output)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_passive_match_is_shown_with_uncertainty(self):
        queue = {'candidates': [], 'passive_dns_observations': [
            {'domain': 'example.com', 'replies': {'A NXDOMAIN': 2},
             'matched_queries': {'A NXDOMAIN': 1}}]}
        page = static_report.render(queue)
        self.assertIn('сопоставлено с запросом: A NXDOMAIN: 1', page)
        self.assertIn('подлинность не проверяется', page)

    def test_untrusted_values_are_escaped_without_external_content(self):
        queue = {"candidates": [{"domain": '<script>alert(1)</script>',
                                "all_results": {"tcp_error": 2}, "last_observed": "now"}]}
        page = static_report.render(queue)
        self.assertNotIn('<script>alert(1)</script>', page)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', page)
        self.assertIn("default-src 'none'", page)
        self.assertNotIn('<script', page)
        self.assertIn('Ошибка соединения TCP: 2', page)

    def test_empty_queue_and_invalid_input(self):
        self.assertIn("Нет случаев для просмотра", static_report.render({"candidates": []}))
        self.assertIn('пустой отчёт не подтверждает отсутствие проблем', static_report.render({"candidates": []}))
        self.assertIn('не видит HTTP-статусы внутри HTTPS', static_report.render({"candidates": []}))
        self.assertIn('DoH, DoT, IPv6, DNS по TCP', static_report.render({"candidates": []}))
        self.assertIn("Неразобранных результатов: <strong>2</strong>", static_report.render({"candidates": [], "invalid_results": 2}))
        with self.assertRaises(ValueError):
            static_report.render({"candidates": "invalid"})

    def test_interface_observations_are_visible_and_escaped(self):
        queue = {"candidates": [{"domain": "example.com", "comparison": {
            "review_hint": "repeated_difference_review_manually",
            "observations": [{"interface": "<wan>", "attempts": [{"http_status": 403}, {"http_status": 403}]},
                             {"interface": "vpn", "attempts": [{"http_status": 200, "elapsed_ms": 120}]}]}}]}
        page = static_report.render(queue)
        self.assertIn("&lt;wan&gt;: 403, 403", page)
        self.assertIn("vpn: 200 (120 мс)", page)
        self.assertNotIn("<wan>", page)

    def test_comparison_target_is_html_escaped(self):
        queue = {'candidates': [{'domain': 'example.com', 'comparison': {
            'target_address': '<bad>', 'observations': []}}]}
        page = static_report.render(queue)
        self.assertIn('проверенный адрес: &lt;bad&gt;', page)
        self.assertNotIn('<bad>', page)

    def test_comparison_explains_dns_source(self):
        queue = {'candidates': [{'domain': 'example.com', 'comparison': {
            'dns_route': 'system_default_unverified', 'observations': []}}]}
        self.assertIn('системный DNS; его маршрут не проверен', static_report.render(queue))

    def test_comparison_timestamp_is_escaped_and_legacy_time_is_unknown(self):
        comparison = {'observations': [], 'started_at': '<bad>'}
        queue = {'candidates': [{'domain': 'example.com', 'comparison': comparison}]}
        self.assertIn('начало по часам устройства: &lt;bad&gt;', static_report.render(queue))
        del comparison['started_at']
        self.assertIn('время проверки не указано', static_report.render(queue))

    def test_latest_record_is_a_historical_label(self):
        queue = {"candidates": [{"domain": "example.com", "last_result": "responded", "last_observed": "then"}]}
        page = static_report.render(queue)
        self.assertIn('Последняя запись в журнале', page)
        self.assertIn('Получен ответ; then', page)

    def test_passive_dns_signal_is_not_presented_as_proof(self):
        queue = {"candidates": [{"domain": "example.com", "passive_dns_replies": {"A NXDOMAIN": 2}}]}
        page = static_report.render(queue)
        self.assertIn('DNS-ответы без подтверждения: A NXDOMAIN: 2', page)

    def test_passive_only_domain_is_separate_and_escaped(self):
        queue = {"candidates": [], "passive_dns_observations": [
            {"domain": "<private>.ru", "replies": {"A NXDOMAIN": 1}}]}
        page = static_report.render(queue)
        self.assertIn('Пассивные DNS-ответы', page)
        self.assertIn('&lt;private&gt;.ru', page)
        self.assertNotIn('<private>', page)
        self.assertIn('не предложения для VPN', page)

    def test_seen_domains_are_not_candidates_and_are_escaped(self):
        queue = {"candidates": [], "observed_domains": [{"domain": "<private>.ru", "count": 1, "last": "then"}]}
        page = static_report.render(queue)
        self.assertIn('Замеченные домены', page)
        self.assertIn('&lt;private&gt;.ru', page)
        self.assertIn('не означает ошибку или блокировку', page)

    def test_cli_does_not_overwrite_report(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            queue = base / "queue.json"
            output = base / "report.html"
            queue.write_text(json.dumps({"candidates": []}), encoding="utf-8")
            output.write_text("keep", encoding="utf-8")
            result = subprocess.run([sys.executable, "static_report.py", str(queue), "--out", str(output)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
