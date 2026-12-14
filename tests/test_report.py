import json
from pathlib import Path
import tempfile
import unittest

import report


def line(name, attempts, http=None):
    data = {"domain": name, "attempts": attempts, "http": http or []}
    return "2026-11-30 12:00:00 result " + name + " " + json.dumps(data)


class ReportTests(unittest.TestCase):
    def test_history_keeps_latest_changes_and_groups_retries(self):
        from review_queue import make_queue
        from static_report import render
        lines = [line('a.example', [{'code': 'ok', 'http_status': status}])
                 for status in (200, 403, 451, 403, 503, 200, 200)]
        summary = report.summarize(lines)
        queue = make_queue(summary)
        row = queue['candidates'][0]
        self.assertTrue(row['phases_truncated'])
        self.assertEqual([phase['status'] for phase in row['phases']], [403, 451, 403, 503, 200])
        self.assertEqual(row['phases'][-1]['count'], 2)
        page = render(queue)
        self.assertIn('Ранние изменения скрыты', page)
        self.assertIn('HTTP 200 × 2', page)
        self.assertNotIn('a.example', json.dumps(report.totals(summary)))
        row['phases'][0]['start'] = '<script>alert(1)</script>'
        self.assertNotIn('<script>', render(queue))
        row['phases'][0]['count'] = True
        self.assertNotIn('История ответов', render(queue))

    def test_history_detail_limit_preserves_queue_counts(self):
        from review_queue import make_queue
        lines = [line('domain%d.example' % n, [{'code': 'tcp_timeout'}]) for n in range(251)]
        queue = make_queue(report.summarize(lines), minimum=1)
        self.assertEqual(len(queue['candidates']), 251)
        self.assertEqual(sum('phases' in row for row in queue['candidates']), 250)

    def test_partial_success_in_latest_record_stays_visible_to_strict_review(self):
        from review_queue import make_queue
        bad = line('a.example', [{'code': 'tcp_timeout'}])
        for mixed in (line('a.example', [{'code': 'ok', 'http_status': 200}, {'code': 'tcp_timeout'}]),
                      line('a.example', [{'code': 'tcp_timeout'}], [{'status': 204}])):
            result = make_queue(report.summarize([bad, mixed]))
            self.assertTrue(result['candidates'][0]['latest_includes_2xx'])
            result = make_queue(report.summarize([mixed, bad]))
            self.assertFalse(result['candidates'][0]['latest_includes_2xx'])
        self.assertEqual(report.summarize([line('a.example', {})])['invalid_results'], 1)

    def test_cluster_uses_latest_failures_and_exact_two_minute_window(self):
        from review_queue import make_queue
        def event(name, at, code='tcp_timeout'):
            return line(name, [{'code': code}]).replace('12:00:00', at)
        def marked(lines):
            return {row['domain'] for row in report.summarize(lines)['domains'] if row['clustered_failure']}
        entries = [event('a.one.example', '12:00:00'), event('b.one.example', '12:00:01'),
                   event('two.example', '12:01:00', 'dns_error')]
        self.assertFalse(marked(entries))
        self.assertFalse(marked(entries + [event('three.example', '12:02:02')]))
        failures = entries + [event('three.example', '12:02:00', 'tls_error')]
        self.assertEqual(marked(failures), {'a.one.example', 'b.one.example', 'two.example', 'three.example'})
        queue = make_queue(report.summarize(failures), minimum=1)
        self.assertTrue(all(item['clustered_failure'] for item in queue['candidates']))
        self.assertFalse(marked(failures + [event('three.example', '12:03:00', 'ok')]))
        self.assertFalse(marked(list(reversed(failures))))
        self.assertFalse(marked(failures + [event('four.example', 'not-time')]))

    def test_http_refusals_do_not_count_as_connection_outages(self):
        lines = [line(name, [{'http_status': 403}]) for name in ('one.example', 'two.example', 'three.example')]
        self.assertFalse(any(row['clustered_failure'] for row in report.summarize(lines)['domains']))

    def test_inconsistent_http_attempts_are_not_reported_as_stable_denial(self):
        for statuses in ((403, 200), (503, 204), (200, 403)):
            with self.subTest(statuses=statuses):
                result = {'attempts': [{'code': 'ok', 'http_status': status} for status in statuses]}
                self.assertEqual(report.verdict(result), 'http_mixed_results')

    def test_latest_attempt_status_does_not_skip_a_later_failure(self):
        summary = report.summarize([line('example.com', [{'code': 'http_error_status', 'http_status': 403},
                                                          {'code': 'ok', 'http_status': 200}])])
        recovered = summary['domains'][0]
        self.assertEqual(recovered['last_result'], 'http_mixed_results')
        self.assertEqual(recovered['last_attempt_http_status'], 200)
        from review_queue import make_queue
        from static_report import render
        page = render(make_queue(summary, minimum=1))
        self.assertIn('Разные ответы HTTP в одной проверке', page)
        self.assertIn('последняя основная попытка в записи: HTTP 200 (только заголовок)', page)
        failed = report.summarize([line('example.com', [{'code': 'ok', 'http_status': 200},
                                                         {'code': 'tcp_timeout'}])])['domains'][0]
        self.assertIsNone(failed['last_attempt_http_status'])
    def test_address_limit_is_not_a_block_or_dns_failure(self):
        entry = line('example.com', [{'code': 'too_many_dns_addresses'}])
        result = report.summarize([entry, entry])
        self.assertEqual(result['domains'][0]['counts'], {'dns_address_limit': 2})
        from review_queue import make_queue
        self.assertEqual(make_queue(result)['candidates'], [])

    def test_domain_count_is_bounded_even_for_untrusted_logs(self):
        lines = ['2026-12-02 20:00:00 result d%d.example tcp_timeout' % n for n in range(5001)]
        result = report.summarize(lines)
        self.assertEqual(len(result['domains']), 5000)
        self.assertEqual(result['invalid_results'], 0)
        self.assertEqual(result['omitted_result_records'], 1)
        self.assertEqual(report.totals(result)['omitted_result_records'], 1)

    def test_log_reader_rejects_oversize_instead_of_truncating(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'log'
            path.write_bytes(b' ' * (report.MAX_LOG_BYTES + 1))
            with self.assertRaises(ValueError):
                report.load_log(path)

    def test_denial_is_not_called_geoblock(self):
        result = report.summarize([line("example.com", [{"code": "ok", "http_status": 403}])])
        self.assertEqual(result["domains"][0]["counts"], {"http_access_denied": 1})

    def test_redirect_denial_and_malformed_record(self):
        result = report.summarize([line("example.com", [{"code": "ok"}], [{"status": 403}]),
                                   "2026-11-30 12:00:00 result example.com not-json"])
        self.assertEqual(result["invalid_results"], 1)
        self.assertEqual(result["domains"][0]["counts"], {"http_access_denied": 1})

    def test_dns_error_and_repeated_results(self):
        entry = line("missing.example", [{"code": "dns_name_unresolved"}])
        result = report.summarize([entry, entry])
        self.assertEqual(result["domains"][0]["counts"], {"dns_error": 2})

    def test_legacy_dns_hijack_is_only_a_suspicious_answer(self):
        result = report.summarize(["2026-11-29 16:31:18 result example.com dns_hijack"])
        self.assertEqual(result["domains"][0]["counts"], {"dns_suspicious_answer": 1})

    def test_missing_or_empty_attempts_are_not_success(self):
        self.assertEqual(report.verdict({"attempts": []}), "needs_review")

    def test_http_errors_and_unknown_status_are_not_called_success(self):
        for status, expected in ((429, 'http_server_or_rate_error'), (503, 'http_server_or_rate_error'),
                                 (404, 'http_client_error'), (403, 'http_access_denied'),
                                 (200, 'responded'), (None, 'response_status_unknown')):
            with self.subTest(status=status):
                self.assertEqual(report.verdict({'attempts': [{'code': 'ok', 'http_status': status}]}), expected)

    def test_denial_takes_precedence_over_server_error(self):
        value = {'attempts': [{'code': 'ok', 'http_status': 503}, {'code': 'ok', 'http_status': 403}]}
        self.assertEqual(report.verdict(value), 'http_access_denied')

    def test_last_result_is_last_log_record_not_claimed_current(self):
        result = report.summarize([line('example.com', [{'code': 'tcp_timeout'}]),
                                   line('example.com', [{'code': 'ok', 'http_status': 200}])])
        self.assertEqual(result['domains'][0]['last_result'], 'responded')
        self.assertEqual(result['domains'][0]['first'], '2026-11-30 12:00:00')
        self.assertEqual(result['domains'][0]['counts']['tcp_error'], 1)

    def test_first_and_last_are_log_order_not_a_duration_claim(self):
        first = line('example.com', [{'code': 'tcp_timeout'}])
        second = line('example.com', [{'code': 'tcp_timeout'}]).replace('12:00:00', '11:00:00', 1)
        item = report.summarize([first, second])['domains'][0]
        self.assertEqual(item['first'], '2026-11-30 12:00:00')
        self.assertEqual(item['last'], '2026-11-30 11:00:00')
        self.assertTrue(item['log_time_order_uncertain'])

    def test_bad_timestamp_makes_log_order_uncertain(self):
        first = line('example.com', [{'code': 'tcp_timeout'}])
        bad = first.replace('2026-11-30', '2026-99-99', 1)
        item = report.summarize([first, bad])['domains'][0]
        self.assertTrue(item['log_time_order_uncertain'])
        self.assertEqual(item['counts']['tcp_error'], 2)

    def test_clock_rollback_in_another_domain_marks_all_result_histories(self):
        later = line('example.com', [{'code': 'tcp_timeout'}])
        earlier = line('other.com', [{'code': 'tcp_timeout'}]).replace('12:00:00', '11:00:00', 1)
        result = report.summarize([later, earlier])
        self.assertEqual(len(result['domains']), 2)
        self.assertTrue(all(item['log_time_order_uncertain'] for item in result['domains']))

    def test_passive_dns_reply_is_separate_from_probe_verdict(self):
        reply = '2026-11-30 12:00:00 dns_reply example.com {"type":"A","response":"NXDOMAIN"}'
        result = report.summarize([reply, line('example.com', [{'code': 'ok', 'http_status': 200}])])
        item = result['domains'][0]
        self.assertEqual(item['counts'], {'responded': 1})
        self.assertEqual(item['passive_dns_replies'], {'A NXDOMAIN': 1})
        self.assertEqual(result['invalid_passive_replies'], 0)
        self.assertEqual(report.summarize([reply])['domains'], [])
        self.assertEqual(report.summarize([reply])['passive_dns_observations'][0]['domain'], 'example.com')

    def test_matched_and_legacy_dns_answers_are_kept_separate(self):
        prefix = '2026-11-30 12:00:00 dns_reply example.com '
        lines = [prefix + '{"type":"A","response":"NXDOMAIN","query_match":true}',
                 prefix + '{"type":"A","response":"NXDOMAIN"}',
                 prefix + '{"type":"A","response":"NXDOMAIN","query_match":"true"}']
        result = report.summarize(lines)
        observation = result['passive_dns_observations'][0]
        self.assertEqual(observation['replies'], {'A NXDOMAIN': 2})
        self.assertEqual(observation['matched_queries'], {'A NXDOMAIN': 1})
        self.assertEqual(result['invalid_passive_replies'], 1)

    def test_seen_names_are_history_not_failures(self):
        summary = report.summarize(['2026-12-01 10:00:00 seen example.ru ',
                                    '2026-12-01 10:00:01 seen example.com '])
        self.assertEqual(summary['domains'], [])
        self.assertEqual([x['domain'] for x in summary['observed_domains']], ['example.com', 'example.ru'])
        self.assertNotIn('example.ru', json.dumps(report.totals(summary)))

    def test_legacy_ok_does_not_assert_http_access(self):
        result = report.summarize(["2026-11-29 16:31:18 result example.com ok"])
        self.assertEqual(result["domains"][0]["counts"], {"legacy_ok_http_status_unknown": 1})

    def test_summary_omits_domain_and_time(self):
        result = report.summarize([line("example.com", [{"code": "tcp_timeout"}])])
        aggregate = json.dumps(report.totals(result))
        self.assertNotIn("example.com", aggregate)
        self.assertNotIn("2026-11-30", aggregate)
        self.assertIn("tcp_error", aggregate)

    def test_summary_counts_passive_matches_without_names(self):
        prefix = '2026-11-30 12:00:00 dns_reply secret.example '
        result = report.summarize([prefix + '{"type":"A","response":"NXDOMAIN","query_match":true}',
                                   prefix + '{"type":"A","response":"NXDOMAIN"}'])
        aggregate = report.totals(result)
        self.assertNotIn('secret.example', json.dumps(aggregate))
        self.assertEqual(aggregate['passive_dns_reply_counts_shown']['A NXDOMAIN'], 2)
        self.assertEqual(aggregate['passive_dns_matched_counts_shown']['A NXDOMAIN'], 1)


if __name__ == "__main__":
    unittest.main()
