import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from audit_report import export
from demo_dashboard import demo_files


class AuditReportTests(unittest.TestCase):
    def test_public_example_is_deterministic_private_and_navigable(self):
        import re
        from demo_cases import queue_example
        with patch('socket.socket', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError):
            page = queue_example()
        self.assertEqual(page, (Path(__file__).resolve().parents[1]/'examples/review.html').read_text(encoding='utf8'))
        self.assertIn('Разных доменов — 5', page)
        self.assertIn('Сверить пересечения — 2', page)
        self.assertIn('Сохранить маршрут — 1', page)
        self.assertIn('Проверить вручную — 1', page)
        for href in re.findall('href="([^"]+)"', page):
            self.assertTrue(href.startswith('#'))
            self.assertEqual(page.count('id="' + href[1:] + '"'), 1)
        for hidden in ('<script', '<form', '1.1.1.1', '8.8.8.8', 'https://', 'http://'):
            self.assertNotIn(hidden, page)

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.now = datetime.now(timezone.utc)
        self.snapshot, self.report = demo_files(Path(work.name), self.now)
        self.out = Path(work.name) / 'summary.html'

    def test_summary_is_read_only_and_excludes_addresses(self):
        with patch('socket.socket', side_effect=AssertionError), patch('subprocess.Popen', side_effect=AssertionError):
            export(self.snapshot, self.report, self.out, self.now)
        page = self.out.read_text(encoding='utf-8')
        for label in ('Сверить пересечения · 1', 'Оставить в VPN · 1', 'Проверить позже · 1'):
            self.assertIn(label, page)
        self.assertIn('Домен есть в нескольких списках', page)
        self.assertIn('Первый путь — HTTP 403 во всех замерах. Второй — страница ответила успешно 3 из 3.', page)
        self.assertIn('HTTP 429', page)
        for hidden in ('<script', '<form', '1.1.1.1', 'demo-2', 'direct.example.ru'):
            self.assertNotIn(hidden, page)
        with self.assertRaises(FileExistsError):
            export(self.snapshot, self.report, self.out, self.now)

    def test_path_description_uses_no_private_values_or_forged_labels(self):
        from dashboard import path_summary
        import json
        rows = json.loads(self.report.read_bytes())['results'][0]['comparisons']
        for r in rows:
            r['observations'][0]['attempts'] = [{'error': 'ConnectionResetError'}]
            r['description'] = '<script>private</script>'
        self.assertIn('сбой соединения во всех замерах', path_summary(rows))
        rows[0]['observations'][0]['attempts'] = [{'http_status': 200}]
        self.assertIn('успешных замеров 1 из 3', path_summary(rows))
        rows[0]['observations'][0]['attempts'] = [{'http_status': 200, 'redirect_host': 'private.invalid'}]
        self.assertNotIn('private', path_summary(rows))
        self.assertNotIn('успешных замеров 1', path_summary(rows))
        rows[1]['egress_distinct'] = False
        self.assertIn('не подтверждено', path_summary(rows))

    def test_incomplete_batch_cannot_inflate_recovery_count(self):
        from audit_report import overview
        batch = dict(reason='interrupted', source_group='A&B',
                     states={'a.example': 'repeated_root_responses_review_manually',
                             'b.example': 'rate_limited'})
        page = overview([batch], {'a.example': {}, 'b.example': {}}, set())
        self.assertIn('Проверить вручную — 0', page)
        self.assertIn('Проверить позже — 1', page)
        self.assertIn('Недостаточно данных — 1', page)
        self.assertIn('проверка не завершена', page)
        self.assertIn('A&amp;B', page)

    def test_guarded_counts_match_individual_reports(self):
        from audit_report import overview
        batches = [dict(reason='completed', source_group=name,
                        states={domain:'repeated_root_responses_review_manually' for domain in names})
                   for name, names in [('one', ['a.example', 'b.example']), ('two', ['voice.discord.com'])]]
        page = overview(batches, {}, set(), {'login.a.example'})
        for label in ('Сохранить маршрут — 2', 'Проверить вручную — 1', 'Недостаточно данных — 0'):
            self.assertIn(label, page)
        self.assertEqual(page.count('сохранить маршрут 1'), 2)
        self.assertNotIn('login.a.example', page)

    def test_related_rules_require_a_label_boundary(self):
        from rule_review import CoverageIndex
        coverage = CoverageIndex({'group': {'entries': ['service.example', 'cdn.service.example'],
                                            'excluded_entries': ['media.service.example']}})
        self.assertFalse(coverage.warnings('otherservice.example'))
        self.assertFalse(coverage.warnings('service.example.net'))
        self.assertEqual(len(coverage.warnings('service.example')), 2)
        self.assertEqual(len(coverage.warnings('cdn.service.example')), 1)
        self.assertEqual(len(coverage.warnings('a.media.service.example')), 2)

    def test_stale_or_changed_inputs_never_publish(self):
        with self.assertRaises(ValueError):
            export(self.snapshot, self.report, self.out, self.now + timedelta(days=2))
        data = json.loads(self.snapshot.read_text(encoding='utf-8'))
        data['groups'][0]['entries'].append('other.example')
        self.snapshot.write_text(json.dumps(data), encoding='utf-8')
        with self.assertRaises(ValueError):
            export(self.snapshot, self.report, self.out, self.now)
        self.assertFalse(self.out.exists())

    def test_conflicting_shared_domain_is_not_a_recovery(self):
        data = json.loads(self.report.read_text(encoding='utf-8'))
        data.update(source_group='demo-2', window_offset=None, not_selected=2,
                    skipped_special_or_invalid=0, results=[data['results'][-1]])
        for index, item in enumerate(data['results'][0]['comparisons']):
            item['started_at'] = (self.now + timedelta(minutes=5 * index)).isoformat()
            item['observations'][0]['attempts'] = [{'http_status': 403}]
        later = self.now + timedelta(minutes=11)
        data['created_at'] = later.isoformat()
        second = self.report.with_name('later.json')
        second.write_text(json.dumps(data), encoding='utf-8')
        for order in ([second, self.report], [self.report, self.report]):
            with self.assertRaises(ValueError):
                export(self.snapshot, order, self.out, later)
        export(self.snapshot, [self.report, second], self.out, later)
        page = self.out.read_text(encoding='utf-8')
        for index in (1, 2):
            self.assertIn(f'href="#batch-{index}"', page)
            self.assertIn(f'id="batch-{index}"', page)
        self.assertEqual(page.count('href="#top"'), 2)
        self.assertIn('Результаты расходятся', page)
        self.assertIn('Записей — 4. Разных доменов — 3', page)
        self.assertIn('Проверить вручную — 0', page)
        self.assertIn('Недостаточно данных — 2', page)
        self.assertNotIn('Проверить вручную · 1', page)
