import base64
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
import re
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

from dashboard import sequence_preview, Dashboard, read_confirmation, read_recent_events, read_maintenance_report, serve_bounded
from private_file import write_private_new
from inventory_diff import snapshot_fingerprint


def decision_token(page):
    return re.search(r'name="token" value="([A-Za-z0-9_-]+)"', page).group(1)


class DashboardTests(unittest.TestCase):
    def test_find_domain_lists_shows_matches_and_exclusions_from_snapshot(self):
        source = Path(self.temp.name) / 'inventory.json'
        source.write_text(json.dumps(dict(
            network_changes=False, created_at=datetime.now(timezone.utc).isoformat(),
            groups=[dict(name='<vpn>', entries=['example.com', 'other.test', 'IMG.shop.example.com'],
                         excluded_entries=['shop.example.com'], routes=[{'interface': 'Wireguard0'}])])))
        self.server.inventory_full_path = source
        url = '/find-in-lists?domain=Shop.example.com.'
        self.assertEqual(self.request(path=url, headers={'Authorization': 'Basic invalid'})[0], 401)
        code, _, page = self.request(path=url)
        self.assertEqual(code, 200)
        for value in ('Совпадений — 3', 'Точное имя', 'Исключение', 'Родительское правило',
                      'Поддомен', 'Wireguard0', '&lt;vpn&gt;'):
            self.assertIn(value, page)
        self.assertNotIn('other.test', page)
        self.assertEqual(self.request(path='/find-in-lists?domain=https%3A%2F%2Fexample.com')[0], 400)
        self.assertEqual(self.request(path='/find-in-lists?domain=example.com&domain=other.test')[0], 400)
        self.assertIn('Совпадений — 0', self.request(path='/find-in-lists?domain=unrelated.ru')[2])

    def test_domain_result_download_binds_report_and_selection(self):
        from audit_session import AuditSession
        from manual_apply import check_proposal
        from inventory_diff import load_snapshot
        from domain_session import verdict

        root = Path(self.temp.name)
        now = datetime.now(timezone.utc)
        first, current = root / 'before.json', root / 'current.json'
        snapshot = dict(network_changes=False,
                        source_commands=['show rc object-group fqdn', 'show rc dns-proxy route'],
                        groups=[dict(name='scanner', entries=['old.example'], excluded_entries=[],
                                     routes=[dict(interface='Wireguard0')])])
        first.write_text(json.dumps(dict(snapshot, created_at=(now - timedelta(minutes=2)).isoformat())))
        current.write_text(json.dumps(dict(snapshot, created_at=(now - timedelta(minutes=1)).isoformat())))
        manifest = root / 'manifest.json'
        manifest.write_text(json.dumps(dict(version=1, group='scanner', interface='Wireguard0',
                                            entries=['old.example'])))
        self.server.inventory_before_path = first
        self.server.inventory_full_path = current
        self.server.site_declarations = (manifest,)
        session = AuditSession(current, root, ['scanner'], 'wan', 'vpn', clock=lambda: now,
                               controls=('reference.test', 'home'))
        self.addCleanup(session.close)
        with patch('audit_session.validate_interfaces'):
            session.arm(session.digest)
        self.server.audit_session = session

        def series(domain, target_address, direct):
            return dict(comparisons=[
                dict(domain=domain, target_address=target_address,
                     started_at=(now - timedelta(minutes=offset)).isoformat(),
                     egress_distinct=True, automatic_route_change=False,
                     observations=[dict(interface='wan', egress_stable=True, attempts=[direct]),
                                   dict(interface='vpn', egress_stable=True, attempts=[dict(http_status=200)])])
                for offset in (11, 6, 1)],
                context_label='home', automatically_approved=False, network_changes=False, error_type=None)
        name = 'new.example'
        data = dict(series(name, '8.8.8.8', dict(error='TimeoutError')),
                    control_series=series('reference.test', '1.1.1.1', dict(http_status=200)),
                    review=dict(state='repeated_difference_manual_review'))
        reason, expiry = verdict(data, name, 'home', 'wan', 'vpn', now)
        self.assertEqual(reason, 'review')
        evidence = root / 'site-demo.json'
        raw = json.dumps(data).encode()
        evidence.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        session.site_result = dict(name=name, reason=reason, expiry=expiry, filename=evidence.name,
                                   evidence_sha256=digest, finished=now, notes=[], targets=3, references=3,
                                   interfaces=('wan', 'vpn'))
        url = '/site-lists/' + digest
        self.assertIn(url, self.request(path='/maintenance')[2])
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}

        def offer():
            status, _, page = self.request(path=url)
            self.assertEqual(status, 200, page)
            return 'token=' + decision_token(page)

        def download(token):
            return self.request('POST', '/site-download', headers=headers, body=token)

        token = offer()
        evidence.write_bytes(raw + b' ')
        self.assertEqual(download(token)[0], 409)
        evidence.write_bytes(raw)
        token = offer()
        self.server.protect_file = root / 'protected.txt'
        self.server.protect_file.write_text(name)
        self.assertEqual(download(token)[0], 409)
        self.server.protect_file = None
        token = offer()
        status, response_headers, body = download(token)
        self.assertEqual(status, 200, body)
        self.assertIn('attachment', dict(response_headers)['Content-Disposition'])
        payload = json.loads(body)
        self.assertEqual((payload['domain'], payload['group']), (name, 'scanner'))
        check_proposal(load_snapshot(current), payload)
        self.assertEqual(download(token)[0], 403)
        now += timedelta(minutes=11)
        self.assertEqual(self.request(path=url)[0], 409)

    def test_domain_session_confirmed_name_cannot_be_substituted(self):
        from audit_session import AuditSession
        from demo_dashboard import demo_files
        root = Path(self.temp.name)
        root.chmod(0o700)
        inventory, _ = demo_files(root, datetime.now(timezone.utc))
        self.server.inventory_full_path = inventory
        s = AuditSession(inventory, root, ['demo-1'], 'wan', 'vpn', controls=('ref.example', 'home'))
        with patch('audit_session.validate_interfaces'):
            s.arm(s.digest)
        self.server.audit_session = s
        self.server.queue_path = None
        self.assertIn('Самостоятельный сеанс ревизии без очереди наблюдателя', self.request()[2])
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        def candidate(name):
            token = decision_token(self.request(path='/manual')[2])
            return self.request('POST', '/selection', headers=headers,
                                body='token=' + token + '&manual_domain=' + name)
        def post(data):
            return self.request('POST', '/session-site', headers=headers, body=data)[0]
        self.assertEqual(candidate('example.ru')[0], 400)
        self.assertNotIn('/session-site', candidate('a.ref.example')[2])
        code, _, page = candidate('Case.example')
        self.assertEqual(code, 200)
        self.assertIn('Подтвердить проверку домена', page)
        self.assertEqual(s.view()[0], 'ready')
        form = 'token=' + decision_token(page)
        self.assertEqual(post(form+'&name=other.example'), 400)
        self.assertEqual(post(form), 202)
        self.assertEqual(post(form), 403)
        self.assertEqual(s.site, 'case.example')
        self.assertNotIn('/session-site', candidate('other.example')[2])
        self.assertEqual(s.site, 'case.example')
        s.close()

    def test_pinned_session_from_http_to_download_without_external_requests(self):
        from audit_session import AuditSession
        from audit_queue import execute
        from demo_dashboard import demo_files
        from maintenance_scan import run
        root = Path(self.temp.name)
        root.chmod(0o700)
        now = datetime.now(timezone.utc) - timedelta(hours=1)
        inventory, _ = demo_files(root, now)
        self.server.inventory_full_path = inventory
        self.server.queue_status_path = root / 'queue-status.json'
        self.server.queue_reports = True
        calls = []
        done = threading.Event()
        paused = threading.Event()
        resume_probe = threading.Event()
        def worker(plan, first, second, **options):
            def sleep(seconds):
                nonlocal now
                now += timedelta(seconds=seconds)
            def probe(name, *args, **kwargs):
                calls.append(name)
                if len(calls) == 1:
                    paused.set()
                    resume_probe.wait(5)
                return dict(domain=name, started_at=now.isoformat(), target_address='8.8.8.8',
                            automatic_route_change=False, egress_distinct=True,
                            observations=[dict(interface=i, egress_stable=True, attempts=[dict(http_status=200)])
                                          for i in [first, second]])
            return run(plan, first, second, **options, probe=probe, sleep=sleep,
                       clock=lambda: now.timestamp(), utcnow=lambda: now)
        def synthetic(*args, **kwargs):
            result = execute(*args, **kwargs, worker=worker)
            if result.get('outcome') == 'reports_complete':
                done.set()
            return result
        with patch('audit_session.validate_interfaces'), patch('audit_queue.validate_interfaces'), \
                patch('maintenance_scan.validate_interfaces'), patch('audit_queue.print_progress'), \
                patch('audit_session.execute', side_effect=synthetic), patch('subprocess.Popen', side_effect=AssertionError):
            s = AuditSession(inventory, root, ['demo-1', 'demo-2'], 'wan', 'vpn', clock=lambda: now)
            s.arm(s.digest)
            self.server.audit_session = s
            s.start()
            try:
                token = decision_token(self.request(path='/session-run')[2])
                self.assertEqual(calls, [])
                headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                           'Content-Type': 'application/x-www-form-urlencoded'}
                self.assertEqual(self.request('POST','/session-run',headers=headers,body='token='+token)[0], 202)
                self.assertTrue(paused.wait(5))
                self.assertIn('session-pause', self.request(path='/maintenance')[2])
                pause = decision_token(self.request(path='/session-pause')[2])
                self.assertEqual(self.request('POST','/session-pause',headers=headers,body='token='+pause)[0], 202)
                resume_probe.set()
                for _ in range(100):
                    if s.view()[0] == 'paused':
                        break
                    done.wait(.025)
                self.assertEqual(s.view()[0], 'paused')
                self.assertEqual(len(calls), 1)
                self.assertEqual(self.request(path='/session-run')[0], 409)
                self.assertIn('Сохранено сравнений — 1', self.request(path='/maintenance')[2])
                resume = decision_token(self.request(path='/session-resume')[2])
                self.assertEqual(self.request('POST','/session-resume',headers=headers,body='token='+resume)[0], 202)
                self.assertEqual(self.request('POST','/session-resume',headers=headers,body='token='+resume)[0], 403)
                self.assertTrue(done.wait(8), s.view())
                page = self.request(path='/maintenance')[2]
                url = re.search(r'href="(/queue-report/[a-f0-9]+)"', page).group(1)
                code, _, report = self.request(path=url)
                self.assertEqual(code, 200)
                self.assertIn('Разных доменов — 5', report)
                self.assertEqual(len(calls), 18)
                self.assertNotIn('direct.example.ru', calls)
            finally:
                resume_probe.set()
                s.close()
            self.assertFalse(s.thread.is_alive())
            decisions = url.replace('/queue-report/', '/queue-decisions/') + '/1'
            self.assertEqual(self.request(path=decisions)[0], 200)
            for groups, second in ((['demo-2'], 'vpn'), (['demo-1', 'demo-2'], 'other-vpn')):
                other = AuditSession(inventory, root, groups, 'wan', second, clock=lambda: now)
                other.arm(other.digest)
                self.server.audit_session = other
                page = self.request(path='/maintenance')[2]
                self.assertNotIn(url, page)
                self.assertIn('Нет записей для выбранных списков', page)
                self.assertEqual(self.request(path=url)[0], 409)
                self.assertEqual(self.request(path=decisions)[0], 409)
                other.close()
            self.server.audit_session = s
            self.assertEqual(self.request(path=url)[0], 200)
            recheck = AuditSession(inventory, root, ['demo-1', 'demo-2'], 'wan', 'vpn',
                                   clock=lambda: now, controls=('reference.test', 'home'))
            self.addCleanup(recheck.close)
            recheck.arm(recheck.digest)
            self.server.audit_session = recheck
            page = self.request(path=decisions)[2]
            self.assertRegex(page, r'audit-[a-zA-Z0-9_-]+/batch-01\.json')
            repeat_url = re.search(r'href="(/queue-recovery/[^"]+)"', page).group(1)
            status, _, page = self.request(path=repeat_url)
            self.assertEqual(status, 200, page)
            token = 'token=' + decision_token(page)
            with patch('domain_session.bounded_measure', side_effect=AssertionError):
                self.assertEqual(self.request('POST', '/site-download', headers=headers, body=token)[0], 403)
                self.assertEqual(self.request('POST', '/queue-recovery', headers=headers, body=token)[0], 202)
                self.assertEqual(self.request('POST', '/queue-recovery', headers=headers, body=token)[0], 403)
            self.assertTrue(recheck.recheck)
            self.assertEqual(recheck.view()[0], 'requested')

    def test_explicit_session_requires_a_matching_form_and_fresh_revision(self):
        from audit_session import AuditSession
        from demo_dashboard import demo_files
        root = Path(self.temp.name)
        root.chmod(0o700)
        inventory, _ = demo_files(root, datetime.now(timezone.utc))
        self.server.inventory_full_path = inventory
        self.assertEqual(self.request(path='/session-run')[0], 404)
        session = AuditSession(inventory, root, ['demo-1'], 'wan', 'vpn')
        with patch('audit_session.validate_interfaces'):
            session.arm(session.digest)
        self.server.audit_session = session
        self.assertIn('Проверить сейчас', self.request(path='/maintenance')[2])
        self.assertEqual(self.request(path='/session-run?x=1')[0], 404)
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        def form(path):
            code, _, page = self.request(path=path)
            self.assertEqual(code, 200)
            return 'token=' + decision_token(page)
        def submit(path, body):
            return self.request('POST', path, headers=headers, body=body)[0]
        start = form('/session-run')
        stop = form('/session-stop')
        self.assertEqual(submit('/session-run', start + '&group=bad'), 400)
        self.assertEqual(submit('/session-run', stop), 403)
        self.assertEqual(self.request('POST', '/session-run', body=start)[0], 403)
        self.assertEqual(session.view()[0], 'ready')
        self.assertEqual(submit('/session-run', start), 202)
        self.assertEqual(submit('/session-run', start), 403)
        self.assertEqual(self.request(path='/session-run')[0], 409)
        self.assertEqual(submit('/session-stop', stop), 409)
        self.assertEqual(submit('/session-stop', form('/session-stop')), 202)
        self.assertFalse(session.tick())
        self.assertNotIn('href="/session-run"', self.request(path='/maintenance')[2])
        self.server.demo_mode = True
        self.assertEqual(self.request(path='/session-stop')[0], 404)
        self.assertEqual(submit('/session-run', start), 405)

    def test_decision_forms_expire_individually_and_are_bounded(self):
        from dashboard import DecisionForms, DECISION_FORM_LIMIT, DECISION_FORM_TTL
        forms = DecisionForms()
        with patch('dashboard.time.monotonic', return_value=100) as clock:
            keys = [forms.issue('hash', frozenset(), i) for i in range(DECISION_FORM_LIMIT + 1)]
            self.assertIsNone(forms.take(keys[0]))
            self.assertIsNone(forms.take('не ключ'))
            self.assertEqual(forms.take(keys[1]), ('hash', frozenset(), 1))
            self.assertIsNone(forms.take(keys[1]))
            clock.return_value += 20
            newer = forms.issue('other', frozenset(), None)
            clock.return_value += DECISION_FORM_TTL - 10
            self.assertIsNone(forms.take(keys[-1]))
            self.assertEqual(forms.take(newer), ('other', frozenset(), None))

    def test_queue_example_is_demo_only(self):
        self.assertEqual(self.request(path='/demo-queue-review')[0],404)
        self.server.demo_mode = True
        code, _, page = self.request(path='/demo-queue-review')
        self.assertEqual(code,200)
        self.assertIn('Демонстрация. Все данные вымышлены.',page)
        self.assertIn('Сверить пересечения — 2',page)

    def test_configuration_summary_integrated_in_maintenance(self):
        from demo_dashboard import demo_files
        root = Path(self.temp.name)
        now = datetime.now(timezone.utc)
        self.server.inventory_full_path, _ = demo_files(root, now)
        path = root / 'settings.json'
        self.server.configuration_status_path = path
        path.write_text(json.dumps(dict(version=1, created_at=now.isoformat(), configuration='different',
                                        network_changes=False, sections=['dns'])))
        page = self.request(path='/maintenance')[2]
        self.assertIn('служба DNS', page)
        self.assertIn('Не сохраняйте чужие правки', page)
        self.assertNotIn('настройки совпали', page)

    def test_decision_sheet_bound_to_report_and_allowed_choices(self):
        from demo_dashboard import demo_files
        root = Path(self.temp.name) / 'decisions'
        root.mkdir()
        inventory, report = demo_files(root, datetime.now(timezone.utc))
        self.server.inventory_full_path = inventory
        self.server.maintenance_report_path = report
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        def sheet():
            path = '/decisions/' + hashlib.sha256(report.read_bytes()).hexdigest()
            self.assertIn(path, self.request(path='/maintenance')[2])
            code, _, page = self.request(path=path)
            self.assertEqual(code, 200)
            return page, 'token=' + decision_token(page)
        def send(body):
            return self.request('POST', '/decisions', headers=headers, body=body)
        page, token = sheet()
        self.assertNotIn('value="m"', page)
        self.assertEqual(send(token + '&0=k&1=r&2=m')[0], 400)
        self.assertEqual(send(token + '&0=k&1=r&2=k')[0], 403)
        data = json.loads(inventory.read_text())
        data['groups'].pop()
        inventory.write_text(json.dumps(data))
        report.write_text(json.dumps(dict(json.loads(report.read_text()), snapshot_fingerprint=snapshot_fingerprint(data))))
        page, token = sheet()
        self.assertEqual(page.count('value="m"'), 1)
        policy = root / 'protect'
        self.server.protect_file = policy
        policy.write_text('sub.recovered.example')
        summary = self.request(path='/maintenance')[2]
        self.assertIn('Под личной защитой в снимке — 1', summary)
        self.assertIn('Сохранить маршрут · 1', summary)
        self.assertNotIn('Перед исключением из VPN', summary)
        self.assertIn('личная защита — оставить в VPN', summary)
        self.assertNotIn('sub.recovered.example', summary)
        self.assertEqual(send(token + '&0=k&1=r&2=m')[0], 409)
        page, token = sheet()
        self.assertIn('Личная защита',page)
        self.assertNotIn('value="m"',page)
        self.assertNotIn('sub.recovered.example',page)
        self.assertEqual(send(token + '&0=k&1=r&2=m')[0],400)
        policy.write_text('bad name')
        summary = self.request(path='/maintenance')[2]
        self.assertIn('Файл личной защиты недоступен', summary)
        self.assertIn('recovered.example', summary)
        self.assertNotIn('href="/decisions/', summary)
        self.assertNotIn('href="/audit-report/', summary)
        self.assertEqual(self.request(path='/decisions/' + hashlib.sha256(report.read_bytes()).hexdigest())[0],409)
        self.server.protect_file = None
        page, token = sheet()
        code, response, body = send(token + '&0=k&1=r&2=m')
        self.assertEqual(code, 200)
        self.assertIn('audit-decisions.json', dict(response)['Content-Disposition'])
        self.assertNotIn('1.1.1.1', body)
        draft = json.loads(body)
        self.assertEqual(draft['choices'][-1], dict(domain='recovered.example', decision='review_for_removal'))
        self.assertFalse(draft['automatic_removal_allowed'])
        from maintenance_scan import recheck_plan
        notes = root / 'notes.json'
        notes.write_text(body, encoding='utf8')
        def recheck():
            return recheck_plan(data, 'demo-1', notes, report, datetime.now(timezone.utc))
        with self.assertRaises(ValueError):
            recheck()  # only a rate-limited entry
        draft['choices'][0]['decision'] = 'recheck'
        notes.write_text(json.dumps(draft), encoding='utf8')
        self.assertEqual(recheck()['selected'], ['denied.example'])
        self.assertEqual(recheck()['deferred_rate_limited'], ['limited.example'])
        draft['choices'][0]['domain'] = 'other.example'
        notes.write_text(json.dumps(draft), encoding='utf8')
        with self.assertRaises(ValueError):
            recheck()
        self.assertEqual(send(sheet()[1] + '&0=k&0=k&1=r&2=m')[0], 403)
        token = sheet()[1]
        report.write_bytes(report.read_bytes() + b' ')
        self.assertEqual(send(token + '&0=k&1=r&2=m')[0], 409)

    def test_summary_download_requires_login_and_original_report(self):
        from demo_dashboard import demo_files
        root = Path(self.temp.name) / 'files'
        root.mkdir()
        inventory, report = demo_files(root, datetime.now(timezone.utc))
        self.server.inventory_full_path = inventory
        self.server.maintenance_report_path = report
        self.server.demo_mode = True
        path = '/audit-report/' + hashlib.sha256(report.read_bytes()).hexdigest()
        self.assertIn(path, self.request(path='/maintenance')[2])
        self.assertEqual(self.request(path=path, headers={'Authorization': 'invalid'})[0], 401)
        code, headers, body = self.request(path=path)
        self.assertEqual(code, 200)
        self.assertIn('vpn-audit.html', dict(headers)['Content-Disposition'])
        self.assertIn('Все данные вымышлены', body)
        self.assertNotIn(self.server.password, body)
        self.assertNotIn('<script', body)
        report.write_bytes(report.read_bytes() + b' ')
        self.assertEqual(self.request(path=path)[0], 409)

    def test_calendar_file_is_read_only_and_refreshed(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'calendar.json'
            original = self.request(path='/schedule.json?frequency=weekly&weekday=6&at=11%3A05')[2]
            path.write_text(original, encoding='utf8')
            self.server.calendar_path = path
            page = self.request(path='/schedule')[2]
            self.assertIn('из файла расписания', page)
            self.assertEqual(page.count('Суббота, '), 3)
            self.assertEqual(self.request(path='/schedule.json')[2], original)
            self.assertNotIn('из файла расписания', self.request(path='/schedule?frequency=off')[2])
            self.assertEqual(path.read_text(encoding='utf8'), original)
            path.write_text('broken')
            self.assertEqual(self.request(path='/schedule')[0], 400)
            self.assertEqual(self.request(path='/schedule.json')[0], 400)
            self.assertEqual(self.request(path='/schedule?frequency=off')[0], 200)

    def test_download_calendar_round_trip(self):
        from audit_queue import load_calendar
        from audit_schedule import Schedule
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'calendar.json'
            for mode, day in [('weekly', 5), ('daily', None), ('monthly', 31), ('off', None)]:
                status, headers, body = self.request(path='/schedule.json?at=14%3A15&weekday=5&monthday=31&frequency=' + mode)
                self.assertEqual(status, 200)
                self.assertIn('audit-schedule.json', dict(headers)['Content-Disposition'])
                self.assertNotIn(self.server.password, body)
                path.write_text(body, encoding='utf8')
                self.assertEqual(load_calendar(path), Schedule(mode, '14:15', 'UTC', day))
        self.assertEqual(self.request(path='/schedule.json?frequency=off&frequency=daily')[0], 400)
        self.assertEqual(self.request('POST', '/schedule.json')[0], 405)

    def test_schedule_preview_get_only_and_not_persistent(self):
        for demo in (True, False):
            self.server.demo_mode = demo
            with patch('subprocess.Popen', side_effect=AssertionError):
                status, _, page = self.request(path='/schedule?frequency=monthly&at=11%3A05&monthday=31')
                self.assertEqual(status, 200)
                self.assertIn('Предпросмотр', page)
                self.assertEqual(page.count('в 11:05'), 3)
                self.assertIn('последний день месяца', page)
                with patch('dashboard.parse_qsl', side_effect=AssertionError('nothing to parse')):
                    status, _, first_open = self.request(path='/schedule')
                self.assertEqual(status, 200)
                self.assertIn('регулярных запусков нет', first_open)
                self.assertEqual(self.request('POST', '/schedule')[0], 405)
                for bad in ('frequency=daily&frequency=off', 'day=5', 'zone=..%2Fetc',
                            'at=%22%3E', 'at=24:01', 'weekday=8', 'monthday=32'):
                    self.assertEqual(self.request(path='/schedule?' + bad)[0], 400)

    def test_progress_respects_empty_batches_and_does_not_round_to_completion(self):
        from dashboard import progress_bar
        self.assertNotIn('<progress', progress_bar('test', 0, 0))
        self.assertIn('99%', progress_bar('test', 999, 1000))
        self.assertIn('100%', progress_bar('test', 90, 90))
        for done, total in ((1, 0), (False, 1), (-1, 30)):
            with self.assertRaises(ValueError):
                progress_bar('test', done, total)

    def test_examples_are_local_and_only_visible_in_demo(self):
        self.assertEqual(self.request(path='/demo-cycle')[0], 404)
        self.assertEqual(self.request(path='/demo-dns')[0], 404)
        from demo_cases import CASES
        self.assertEqual(self.request(path='/examples/recovery')[0], 404)
        self.server.demo_mode = True
        with patch('subprocess.Popen', side_effect=AssertionError):
            status, _, page = self.request(path='/demo-dns')
            self.assertEqual(status, 200)
            self.assertIn('NXDOMAIN', page)
            self.assertNotIn('<form', page)
            self.assertEqual(self.request('POST', '/demo-dns')[0], 405)
            status, _, page = self.request(path='/demo-cycle')
            self.assertEqual(status, 200)
            self.assertEqual(page.count('<summary>'), 4)
            self.assertIn('Вернули одну запись', page)
            self.assertEqual(page.count('<code>news.example</code>'), 2)
            self.assertNotIn('<form', page)
            self.assertEqual(self.request('POST', '/demo-cycle')[0], 405)
            for key, (title, _, _) in CASES.items():
                status, _, page = self.request(path='/examples/' + key)
                self.assertEqual(status, 200)
                self.assertIn('<h2>' + title + '</h2>', page)
                self.assertEqual('Перейти к ручной сверке' in page, key == 'persistent')
                self.assertNotIn('<form', page)
                self.assertEqual(self.request('POST', '/examples/' + key)[0], 405)
            self.assertEqual(self.request(path='/examples/recovery?name=example.com')[0], 404)

    def test_old_pause_confirmation_cannot_follow_the_next_queue(self):
        from demo_dashboard import demo_files
        from maintenance_scan import pause_identity
        from dashboard import read_inventory_full
        root = Path(self.temp.name)
        inventory, _ = demo_files(root, datetime.now(timezone.utc))
        marker = root / ('pause-' + 'd' * 32)
        path = root / 'state.json'
        self.server.inventory_full_path = inventory
        self.server.queue_status_path = path
        self.server.maintenance_stop_file = marker
        self.server.pause_parent_identity = root.stat()
        data = dict(version=1, state='checking', folder='audit-first', digest='a'*64,
                    snapshot=read_inventory_full(inventory)['fingerprint'], pause_id=pause_identity(marker, root.stat()))
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        self.assertEqual(self.request(path='/pause')[0], 409)
        for edit in (dict(pause_id='b'*64), dict(state='stopped'), dict(snapshot='a'*64),
                     dict(folder='audit-<script>'), dict(version=True)):
            path.write_text(json.dumps(dict(data, **edit)))
            self.assertEqual(self.request(path='/pause')[0], 409)
        for edit in (dict(folder='audit-next'), dict(digest='b'*64), dict(state='reports_complete')):
            path.write_text(json.dumps(data))
            code, _, page = self.request(path='/pause')
            self.assertEqual(code, 200)
            self.assertIn('audit-first', page)
            self.assertNotIn(marker.name, page)
            token = self.server.pending_pause[0]
            path.write_text(json.dumps(dict(data, **edit)))
            self.assertEqual(self.request('POST', '/pause', headers=headers, body='token=' + token)[0], 409)
            self.assertFalse(marker.exists())

    def test_dashboard_stops_a_running_multibatch_queue(self):
        from audit_queue import execute
        from audit_schedule import Schedule
        from maintenance_scan import run
        root = Path(self.temp.name)
        marker = root / ('pause-' + 'a' * 32)
        inventory = root / 'inventory.json'
        now = datetime.now(timezone.utc)
        elapsed = 0
        def clock():
            return now + timedelta(seconds=elapsed)
        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds
        inventory.write_text(json.dumps(dict(created_at=now.isoformat(), network_changes=False,
            groups=[dict(name='test', entries=[f'site{i}.example' for i in range(90)],
                         excluded_entries=[], routes=[])])))
        self.server.inventory_full_path = inventory
        self.server.queue_status_path = root / 'queue-status.json'
        self.server.maintenance_stop_file = marker
        self.server.pause_parent_identity = root.stat()
        calls = []
        def probe(name, first, second, **kwargs):
            calls.append(name)
            if len(calls) == 122:
                status = json.loads(self.server.queue_status_path.read_bytes())
                self.assertEqual((status['batch'], status['saved_round']), (2, 1))
                self.assertNotIn(marker.name, json.dumps(status))
                self.assertEqual(self.request(path='/pause')[0], 200)
                headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                           'Content-Type': 'application/x-www-form-urlencoded'}
                token = self.server.pending_pause[0]
                def confirm():
                    self.assertEqual(self.request('POST', '/pause', headers=headers, body='token=' + token)[0], 200)
                if os.name == 'posix':
                    confirm()
                else:
                    # Windows lacks dir_fd. Keep real HTTP, queue and marker observation.
                    with tempfile.TemporaryFile() as temp, patch('dashboard.open_control_dir', return_value=os.dup(temp.fileno())), \
                            patch('dashboard.os.path.samestat', return_value=True), \
                            patch('dashboard.write_private_new', side_effect=lambda name, text, **kw: (root / name).write_text(text)):
                        confirm()
            return dict(domain=name, started_at=clock().isoformat(), target_address='8.8.8.8',
                        automatic_route_change=False, egress_distinct=True,
                        observations=[dict(interface=i, egress_stable=True, attempts=[dict(http_status=200)])
                                      for i in (first, second)])
        def worker(*args, **kwargs):
            kwargs.pop('progress')
            return run(*args, **kwargs, clock=lambda: elapsed, utcnow=clock, sleep=sleep, probe=probe)
        args = (inventory, root, ['test'], 'wan', 'vpn', Schedule('off'))
        opts = dict(manual=True, stop_file=marker, clock=clock, worker=worker, save_rounds=True)
        with patch('maintenance_scan.validate_interfaces'), patch('audit_queue.validate_interfaces'):
            plan = execute(*args, **opts)
            result = execute(*args, **opts, expected=plan['digest'])
            self.assertEqual(result['outcome'], 'interrupted')
            self.assertEqual(len(calls), 122)
            self.assertEqual(result['completed_rows'], 30)
            opts.update(resume=result['folder'], stop_file=root / ('pause-' + 'b'*32))
            resume = execute(*args, **opts)
            self.assertEqual(resume['reuse_samples'], 32)
            self.assertEqual(execute(*args, **opts, expected=resume['digest'])['outcome'], 'reports_complete')
            self.assertEqual(len(calls), 270)
        digest = hashlib.sha256(self.server.queue_status_path.read_bytes()).hexdigest()
        url = '/queue-report/' + digest
        self.assertEqual(self.request(path=url)[0], 404)
        self.server.queue_reports = True
        class SimulatedTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return clock().astimezone(tz)
        with patch('dashboard.datetime', SimulatedTime):
            self.assertIn(url, self.request(path='/maintenance')[2])
            code, headers, page = self.request(path=url)
            self.assertEqual(code, 200)
            self.assertIn('attachment', dict(headers)['Content-Disposition'])
            self.assertIn('Разных доменов — 90', page)
            self.assertNotIn('8.8.8.8', page)
            self.assertEqual(self.request(path='/queue-report/' + 'a'*64)[0], 409)
            base_url = '/queue-decisions/' + digest + '/'
            self.assertIn(base_url+'1', self.request(path='/maintenance')[2])
            self.assertEqual(self.request(path=base_url+'4')[0], 409)
            self.assertEqual(self.request(path=base_url+'0')[0], 404)
            code, _, page = self.request(path=base_url+'2')
            self.assertEqual(code, 200)
            self.assertIn('Часть 2 из 3', page)
            self.assertIn(base_url+'3', page)
            other_page = self.request(path=base_url+'3')[2]
            def submit(sheet):
                headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                           'Content-Type': 'application/x-www-form-urlencoded'}
                values = 'token=' + decision_token(sheet) + ''.join('&%d=k' % i for i in range(30))
                return self.request('POST','/decisions',headers=headers,body=values)
            code, headers, body = submit(page)
            self.assertEqual(code, 200)
            self.assertIn('audit-decisions-02.json', dict(headers)['Content-Disposition'])
            notes = json.loads(body)
            self.assertFalse(notes['network_changes'])
            self.assertEqual(len(notes['choices']),30)
            folder = root/json.loads(self.server.queue_status_path.read_bytes())['folder']
            self.assertEqual(notes['report_sha256'],hashlib.sha256((folder/'batch-02.json').read_bytes()).hexdigest())
            self.assertEqual(submit(page)[0], 403)
            code, headers, body = submit(other_page)
            self.assertEqual(code, 200)
            self.assertIn('audit-decisions-03.json', dict(headers)['Content-Disposition'])
            self.assertEqual(json.loads(body)['report_sha256'], hashlib.sha256((folder/'batch-03.json').read_bytes()).hexdigest())
            page = self.request(path=base_url+'2')[2]
            changed = folder/'batch-01.json'
            changed.write_bytes(changed.read_bytes()+b' ')
            self.assertEqual(submit(page)[0],409)
            self.assertEqual(len(calls),270)

    @unittest.skipUnless(os.name == 'posix', 'requires secure directory operations')
    def test_real_pause_marker_interrupts_scan_without_network(self):
        from maintenance_scan import prepare, run, stop_marker
        root = Path(self.temp.name)
        marker = root / ('pause-' + 'd' * 32)
        inventory = root / 'inventory.json'
        snapshot = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                    'groups': [{'name': 'vpn', 'entries': ['example.com'], 'excluded_entries': [], 'routes': []}]}
        inventory.write_text(json.dumps(snapshot), encoding='utf-8')
        with Dashboard(self.queue, inventory_full_path=inventory, maintenance_stop_file=marker):
            self.assertFalse(marker.exists())
        self.server.inventory_full_path = inventory
        self.server.maintenance_stop_file = marker
        self.server.pause_parent_identity = marker.parent.stat()
        self.assertIn('href="/pause"', self.request(path='/maintenance')[2])
        self.assertEqual(self.request(path='/pause')[0], 200)
        token = self.server.pending_pause[0]
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        self.assertEqual(self.request('POST', '/pause', headers=headers, body='token=' + token)[0], 200)
        self.assertEqual(marker.read_bytes(), b'pause\n')
        self.assertEqual(marker.stat().st_mode & 0o077, 0)
        with patch('maintenance_scan.validate_interfaces'):
            report = run(prepare(snapshot, 'vpn'), 'wan', 'vpn', stop_requested=lambda: stop_marker(marker),
                         probe=self.fail)
        self.assertEqual(report['reason'], 'interrupted')
        self.assertEqual(report['results'][0]['comparisons'], [])
        self.assertEqual(self.request(path='/pause')[0], 409)
        with self.assertRaises(ValueError):
            Dashboard(self.queue, inventory_full_path=inventory, maintenance_stop_file=marker)

    def test_demo_shows_synthetic_outcomes_and_disables_post(self):
        from demo_dashboard import demo_files
        paths = demo_files(Path(self.temp.name), datetime.now(timezone.utc))
        self.server.inventory_full_path, self.server.maintenance_report_path = paths
        self.server.demo_mode = True
        code, _, page = self.request(path='/maintenance')
        self.assertEqual(code, 200)
        for label in ('вымышленные данные', 'Повторяющиеся различия', 'Возможное восстановление',
                      'Сервер ограничил запросы'):
            self.assertIn(label, page)
        self.assertNotIn('href="/manual"', page)
        for path in ('/proposal', '/selection', '/stop', '/pause'):
            self.assertEqual(self.request('POST', path)[0], 405)

    def test_restore_preview_preserves_later_changes(self):
        from inventory_diff import dns_configuration_revision as revision
        root = Path(self.temp.name)
        prior, current, receipt = root / 'prior', root / 'current', root / 'receipt'
        data = dict(created_at='2026-12-10T11:00:00+00:00', network_changes=False,
                    source_commands=['show rc object-group fqdn', 'show rc dns-proxy route'],
                    groups=[dict(name='scanner', entries=['news.example'], excluded_entries=[],
                                 routes=[dict(interface='wg')])])
        prior.write_text(json.dumps(data))
        before = revision(data)
        data['created_at'] = '2026-12-10T12:00:00+00:00'
        data['groups'][0]['entries'].clear()
        after = revision(data)
        proof = dict(kind='manual-remove-v1', group='scanner', interface='wg', domain='news.example',
                     before=before, after=after)
        receipt.write_text(json.dumps(dict(status='saved_dns_fields_match', saved_state_verified=True,
                                           network_changes=True, actual_route_verified=False,
                                           removal_receipt=proof, verified_revision=after)))
        self.server.inventory_full_path, self.server.inventory_before_path = current, prior
        self.server.removal_result_path = receipt
        data['groups'][0]['entries'].append('other.example')
        current.write_text(json.dumps(data))
        page = self.request(path='/maintenance')[2]
        self.assertIn('После удаления были другие изменения', page)
        self.assertIn('Записей после возврата — 2', page)
        self.assertIn(revision(data), page)
        self.assertNotIn('action="/restore"', page)
        data['groups'][0]['entries'].append('cdn.news.example')
        current.write_text(json.dumps(data))
        self.assertIn('пересекающееся правило', self.request(path='/maintenance')[2])

    def test_display_undo_only_with_consistent_receipt_and_running_snapshots(self):
        from inventory_diff import dns_configuration_revision
        root = Path(self.temp.name)
        before, after, addition = root / 'before', root / 'after', root / 'addition'
        data = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
                'groups': [{'name': 'scanner', 'entries': [], 'excluded_entries': [],
                            'routes': [{'interface': 'WG'}]}]}
        before.write_text(json.dumps(data), encoding='utf-8')
        original = dns_configuration_revision(data)
        data['created_at'] = '2026-12-04T10:01:00+00:00'
        data['groups'][0]['entries'] = ['new.example']
        after.write_text(json.dumps(data), encoding='utf-8')
        receipt = {'kind': 'manual-add-v1', 'domain': 'new.example', 'group': 'scanner',
                   'interface': 'WG', 'before': original, 'after': dns_configuration_revision(data)}
        result = {'status': 'saved_dns_fields_match', 'saved_state_verified': True,
                  'actual_route_verified': False, 'network_changes': True, 'receipt': receipt}
        addition.write_text(json.dumps(result), encoding='utf-8')
        self.server.inventory_full_path, self.server.inventory_before_path = after, before
        self.server.addition_result_path = addition
        initial = [path.read_bytes() for path in (before, after, addition)]
        page = self.request(path='/maintenance')[2]
        self.assertIn('При отмене останется строк: 0', page)
        self.assertNotIn('action="/undo"', page)
        self.assertEqual([path.read_bytes() for path in (before, after, addition)], initial)
        for changes in ({'created_at': '2026-12-04T09:00:00+00:00'}, {'source_commands': []}):
            after.write_text(json.dumps(dict(data, **changes)), encoding='utf-8')
            self.assertIn('не прошли сверку', self.request(path='/maintenance')[2])
        after.write_text(json.dumps(data), encoding='utf-8')
        result['receipt']['group'] = '<script>'
        addition.write_text(json.dumps(result), encoding='utf-8')
        page = self.request(path='/maintenance')[2]
        self.assertIn('не прошли сверку', page)
        self.assertNotIn('<script>', page)

    def test_sequence_preview_is_escaped_and_hidden_on_snapshot_change(self):
        path = Path(self.temp.name) / 'snapshot.json'
        data = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                'groups': [{'name': 'vpn<script>', 'entries': ['example.com'], 'excluded_entries': [], 'routes': []}]}
        path.write_text(json.dumps(data), encoding='utf-8')
        self.server.inventory_full_path = path
        self.server.sequence_preview = sequence_preview(path, ['vpn<script>'], [])
        page = self.request(path='/maintenance')[2]
        self.assertIn('Следующая порция · группа <code>vpn&lt;script&gt;</code>', page)
        self.assertIn('Завершённые порции · <strong>0%', page)
        self.assertIn('Записи в завершённых порциях · <strong>0%', page)
        self.assertNotIn('vpn<script>', page)
        data['groups'][0]['entries'].append('other.example')
        path.write_text(json.dumps(data), encoding='utf-8')
        page = self.request(path='/maintenance')[2]
        self.assertIn('Очередь при запуске панели устарела', page)
        self.assertNotIn('Следующая порция', page)

    def test_pause_uses_separate_confirmation_and_fixed_marker(self):
        self.assertEqual(self.request(path='/pause')[0], 404)
        marker = Path(self.temp.name) / ('pause-' + 'a' * 32)
        self.server.maintenance_stop_file = marker
        self.server.pending_stop = ('unrelated',)
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request(path='/pause')
        self.assertEqual(code, 200)
        self.assertNotIn(marker.name, page)
        token = 'token=' + self.server.pending_pause[0]
        with tempfile.TemporaryFile() as temp, patch('dashboard.write_private_new') as write, \
                patch('dashboard.open_control_dir', side_effect=lambda _: os.dup(temp.fileno())) as directory:
            self.server.pause_parent_identity = os.fstat(temp.fileno())
            self.assertEqual(self.request('POST', '/pause', headers=dict(headers, Origin='https://example.com'),
                                          body=token)[0], 403)
            write.assert_not_called()
            self.assertEqual(self.request('POST', '/pause', headers=headers, body=token)[0], 200)
            directory.assert_called_once_with(marker.parent)
            self.assertEqual(write.call_args.args, (marker.name, 'pause\n'))
            self.assertIn('dir_fd', write.call_args.kwargs)
            self.assertEqual(self.request('POST', '/pause', headers=headers, body=token)[0], 403)
            write.assert_called_once()
        self.assertEqual(self.server.pending_stop, ('unrelated',))

    def test_pause_expires_and_cannot_target_another_scan(self):
        root = Path(self.temp.name)
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        with patch('dashboard.write_private_new') as write:
            for expire in (True, False):
                self.server.maintenance_stop_file = root / ('pause-' + 'b' * 32)
                self.request(path='/pause')
                token, marker, start = self.server.pending_pause
                if expire:
                    self.server.pending_pause = (token, marker, start - 121)
                else:
                    self.server.maintenance_stop_file = root / ('pause-' + 'c' * 32)
                self.assertEqual(self.request('POST', '/pause', headers=headers, body='token=' + token)[0], 409)
            write.assert_not_called()

    def test_manual_input_keeps_outage_warning_without_listing_other_sites(self):
        self.queue.write_text(json.dumps({'candidates': [
            {'domain': name, 'decision': 'manual_review_only', 'clustered_failure': True}
            for name in ('example.com', 'private.example')]}), encoding='utf-8')
        self.request(path='/manual')
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + self.server.pending_selection + '&manual_domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('Возможна общая проблема сети', page)
        self.assertNotIn('private.example', page)

    def test_manual_candidate_shows_managed_group_warnings_without_writes(self):
        root = Path(self.temp.name)
        first, second, declaration = root / 'first.json', root / 'second.json', root / 'declaration.json'
        data = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
                'groups': [{'name': 'scanner', 'entries': ['example.com'], 'excluded_entries': [],
                            'routes': [{'interface': 'Wireguard0'}]}]}
        first.write_text(json.dumps(data), encoding='utf-8')
        data['created_at'] = '2026-12-04T10:01:00+00:00'
        second.write_text(json.dumps(data), encoding='utf-8')
        declaration.write_text(json.dumps({'version': 1, 'group': 'scanner', 'interface': 'Wireguard0',
                                           'entries': []}), encoding='utf-8')
        self.server.inventory_before_path, self.server.inventory_full_path = first, second
        self.server.managed_declaration_path = declaration
        before = [p.read_bytes() for p in (first, second, declaration)]
        self.request(path='/manual')
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + self.server.pending_selection + '&manual_domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('точная запись уже присутствует', page)
        self.assertIn('обнаружены дополнительные ограничения группы', page)
        self.assertIn('Запись не выполняется и не разрешена', page)
        self.assertIn('Предварительный отпечаток DNS-полей', page)
        self.assertIn('после операции 1 из 300', page)
        for domain, expected in [('new.example', 'после операции 2 из 300'),
                                 ('cdn.example.com', 'найдено включение <code>example.com</code>')]:
            self.request(path='/manual')
            code, _, page = self.request('POST', '/selection', headers=headers,
                                         body='token=' + self.server.pending_selection + '&manual_domain=' + domain)
            self.assertEqual(code, 200)
            self.assertIn(expected, page)
        self.assertEqual([p.read_bytes() for p in (first, second, declaration)], before)

    def test_strict_proposal_rechecks_evidence_on_download(self):
        root = Path(self.temp.name)
        first, second, declaration = root / 'first', root / 'second', root / 'manifest'
        data = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
                'groups': [{'name': 'scanner', 'entries': [], 'excluded_entries': [],
                            'routes': [{'interface': 'Wireguard0'}]}]}
        first.write_text(json.dumps(data), encoding='utf-8')
        data['created_at'] = '2026-12-04T10:01:00+00:00'
        second.write_text(json.dumps(data), encoding='utf-8')
        declaration.write_text(json.dumps({'version': 1, 'group': 'scanner', 'interface': 'Wireguard0',
                                           'entries': []}), encoding='utf-8')
        self.server.inventory_before_path, self.server.inventory_full_path = first, second
        self.server.managed_declaration_path = declaration
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        from confirmation import evaluate
        now = datetime.now(timezone.utc)
        self.server.required_controls = ('home', 'wan', 'vpn')
        path = root / 'paired.json'
        self.server.confirmation_path = path

        def series(control):
            rows = []
            for minutes in (11, 6, 1):
                rows.append(dict(domain='control.example' if control else 'new.example',
                                 target_address='1.1.1.1' if control else '8.8.8.8',
                                 started_at=(now - timedelta(minutes=minutes)).isoformat(),
                                 egress_distinct=True, automatic_route_change=False, observations=[
                                     dict(interface='wan', egress_stable=True, attempts=[
                                         {'http_status': 200} if control else {'error': 'ConnectionResetError'}]),
                                     dict(interface='vpn', egress_stable=True, attempts=[{'http_status': 200}])]))
            return dict(comparisons=rows, context_label='home', automatically_approved=False, network_changes=False,
                        error_type=None, review=evaluate(rows, 300, now.isoformat(), 3600))

        def preview():
            self.request(path='/manual')
            return self.request('POST', '/selection', headers=headers,
                                body='token=' + self.server.pending_selection + '&manual_domain=new.example')[2]

        self.assertIn('отложила заявку', preview())
        self.assertIsNone(self.server.pending_proposal)
        paired = dict(series(False), control_series=series(True))
        path.write_text(json.dumps(paired))
        def line(attempts):
            return '2026-12-03 10:11:12 result new.example ' + json.dumps(
                dict(domain='new.example', attempts=attempts))
        self.log.write_text(line([{'code': 'ok', 'http_status': 200}]))
        self.assertIn('В журнале есть признаки восстановления', preview())
        self.log.write_text(line([{'code': 'ok', 'http_status': 200}, {'code': 'tcp_timeout'}]))
        self.assertIn('отложила заявку', preview())
        self.log.write_text(line([{'code': 'tcp_timeout'}]))
        import hashlib
        page = preview()
        self.assertIn('Строгая проверка пройдена', page)
        self.assertIn('--require-controls paired.json home wan vpn', page)
        self.assertIn(hashlib.sha256(path.read_bytes()).hexdigest(), page)
        self.assertIn('Замеры действительны до', page)
        token = self.server.pending_proposal[0]
        path.write_text(json.dumps(paired) + ' ')
        self.assertEqual(self.request('POST', '/proposal', headers=headers, body='token=' + token)[0], 409)
        self.assertIn('Строгая проверка пройдена', preview())
        self.log.write_text(line([{'code': 'ok', 'http_status': 204}]))
        trial = self.server.pending_rehearsal[0]
        self.assertEqual(self.request('POST', '/rehearse', headers=headers, body='token=' + trial)[0], 409)
        self.log.write_text('')
        self.assertIn('Строгая проверка пройдена', preview())
        token = self.server.pending_proposal[0]
        dns_path = root / 'dns-check.json'
        self.server.dns_result_path = dns_path
        report = dict(domain='new.example', question_type='A', resolver='9.9.9.9',
                      created_at=now.isoformat(), network_changes=False,
                      results=[dict(interface=i, result=dict(rcode=code, public_answer=code == 0,
                                    advertised_answer_count=1 if not code else 0,
                                    truncated=False, answers_validated=False)) for i, code in [('wan',0),('vpn',3)]])
        dns_path.write_text(json.dumps(report))
        self.assertIn('DNS давал разные ответы', preview())
        self.assertIsNone(self.server.pending_proposal)
        report['domain'] = 'another.example'
        dns_path.write_text(json.dumps(report))
        self.assertIn('Строгая проверка пройдена', preview())
        token = self.server.pending_proposal[0]
        report['domain'] = 'new.example'
        dns_path.write_text(json.dumps(report))
        self.assertEqual(self.request('POST', '/proposal', headers=headers, body='token=' + token)[0], 409)
        from manual_apply import check_controls, ControlCheckFailed
        def verify_dns():
            return check_controls((str(path),'home','wan','vpn',str(dns_path),
                                   hashlib.sha256(dns_path.read_bytes()).hexdigest()), 'new.example')
        with self.assertRaises(ControlCheckFailed):
            verify_dns()
        report['results'][1] = dict(interface='vpn',error='TimeoutError')
        dns_path.write_text(json.dumps(report))
        self.assertIn('отчёт типа A', preview())
        with self.assertRaises(ControlCheckFailed):
            verify_dns()
        report['results'][1] = dict(report['results'][0], interface='vpn')
        dns_path.write_text(json.dumps(report))
        sha = hashlib.sha256(dns_path.read_bytes()).hexdigest()
        self.assertIn('--require-dns comparison.json ' + sha, preview())
        self.assertEqual(verify_dns(), hashlib.sha256(path.read_bytes()).hexdigest())
        dns_path.write_text(json.dumps(report) + ' ')
        with self.assertRaises(ValueError):
            check_controls((str(path),'home','wan','vpn',str(dns_path),sha), 'new.example')
        self.server.dns_result_path = None
        preview()
        token = self.server.pending_proposal[0]
        paired['comparisons'][-1]['observations'][0]['attempts'] = [{'http_status': 200}]
        path.write_text(json.dumps(paired))
        self.assertEqual(self.request('POST', '/proposal', headers=headers, body='token=' + token)[0], 409)
        self.assertIn('сайт ответил по первому пути', preview())
        paired = dict(series(False), control_series=series(True))
        paired['comparisons'][0]['egress_distinct'] = False
        path.write_text(json.dumps(paired))
        self.assertIn('Не подтверждены разные выходы', preview())
        paired = dict(series(False), control_series=series(True))
        for item in paired['comparisons']:
            item['observations'][0]['attempts'] = [{'http_status': 403}]
        path.write_text(json.dumps(paired))
        self.assertIn('Причину отказа нужно проверить вручную', preview())
        self.assertIsNone(self.server.pending_proposal)

    def test_proposal_offered_only_for_consistent_declared_group(self):
        root = Path(self.temp.name)
        first, second, declaration = root / 'first', root / 'second', root / 'manifest'
        data = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
                'groups': [{'name': 'scanner', 'entries': [], 'excluded_entries': [],
                            'routes': [{'interface': 'Wireguard0'}]}]}
        first.write_text(json.dumps(data), encoding='utf-8')
        data['created_at'] = '2026-12-04T10:01:00+00:00'
        second.write_text(json.dumps(data), encoding='utf-8')
        declaration.write_text(json.dumps({'version': 1, 'group': 'scanner', 'interface': 'Wireguard0',
                                           'entries': []}), encoding='utf-8')
        self.server.inventory_before_path, self.server.inventory_full_path = first, second
        self.server.managed_declaration_path = declaration
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        for name in ('new.example', 'xboxlive.com', 'amazonaws.com'):
            self.request(path='/manual')
            code, _, page = self.request('POST', '/selection', headers=headers,
                                         body='token=' + self.server.pending_selection + '&manual_domain=' + name)
            self.assertEqual(code, 200)
            self.assertEqual('dns-preview-v1' in page, name == 'new.example')
            if name != 'new.example':
                self.assertIsNone(self.server.pending_proposal)
                continue
            trial = self.server.pending_rehearsal[0]
            self.assertIn('action="/rehearse"', page)
            status, _, result = self.request('POST', '/rehearse', headers=headers, body='token=' + trial)
            self.assertEqual(status, 200)
            self.assertIn('Откат на копии проверен', result)
            self.assertIn('После отмены — 0', result)
            self.assertEqual(self.request('POST', '/rehearse', headers=headers, body='token=' + trial)[0], 403)
            token = self.server.pending_proposal[0]
            self.assertIn('action="/proposal"', page)
            self.assertIn(token, page)
            self.assertEqual(self.request('POST', '/proposal', headers=dict(headers, Origin='https://example.com'),
                                          body='token=' + token)[0], 403)
            status, received, raw = self.request('POST', '/proposal', headers=headers, body='token=' + token)
            self.assertEqual(status, 200)
            self.assertEqual(dict(received)['Cache-Control'], 'no-store')
            self.assertEqual(dict(received)['Content-Disposition'], 'attachment; filename="proposal.json"')
            self.assertEqual(json.loads(raw)['domain'], name)
            self.assertFalse(json.loads(raw)['network_changes'])
            self.assertEqual(self.request('POST', '/proposal', headers=headers, body='token=' + token)[0], 403)

    def test_manual_domain_has_separate_preview_and_refuses_ru(self):
        self.assertIn('/manual', self.request()[2])
        code, _, page = self.request(path='/manual')
        self.assertEqual(code, 200)
        self.assertIn('Эта форма не меняет роутер', page)
        self.assertIn('только предварительный просмотр', page)
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        token = self.server.pending_selection
        before = self.queue.read_bytes()
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&manual_domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('example.com', page)
        self.assertNotIn('/session-site', page)
        self.assertEqual(self.queue.read_bytes(), before)
        self.request(path='/manual')
        token = self.server.pending_selection
        code, _, _ = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&manual_domain=example.ru')
        self.assertEqual(code, 400)
        self.assertEqual(self.queue.read_bytes(), before)
        self.request(path='/manual')
        token = self.server.pending_selection
        code, _, _ = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&manual_domain=hidden.onion')
        self.assertEqual(code, 400)
        self.assertEqual(self.queue.read_bytes(), before)

    def test_saved_batch_preview_binds_selection_to_snapshot(self):
        path = Path(self.temp.name) / 'inventory.json'
        names = ['site%02d.example' % n for n in range(31)]
        snapshot = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                    'groups': [{'name': 'vpn<script>', 'entries': names + ['skip.ru', 'secret.onion'],
                                'excluded_entries': ['private.example'], 'routes': []}]}
        path.write_text(json.dumps(snapshot))
        self.server.inventory_full_path = path
        url = '/batch/0/0/' + snapshot_fingerprint(snapshot)
        with patch('subprocess.Popen', side_effect=AssertionError):
            self.assertIn(url, self.request(path='/maintenance')[2])
            code, _, page = self.request(path=url)
            self.assertEqual(code, 200)
            self.assertIn('vpn&lt;script&gt;', page)
            self.assertIn('До 90', page)
            self.assertIn('site29.example', page)
            for name in ('site30.example', 'skip.ru', 'secret.onion', 'private.example'):
                self.assertNotIn(name, page)
            second = url.replace('/0/0/', '/0/30/')
            self.assertIn(second, page)
            self.assertIn('site30.example', self.request(path=second)[2])
            self.assertEqual(self.request(path=url.replace('/0/0/', '/0/1/'))[0], 400)
            snapshot['groups'][0]['entries'].append('added.example')
            path.write_text(json.dumps(snapshot))
            self.assertEqual(self.request(path=second)[0], 409)

    def test_list_maintenance_is_only_an_unchecked_saved_snapshot(self):
        path = Path(self.temp.name) / 'inventory.json'
        snapshot = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                    'groups': [{'name': 'vpn<script>', 'entries': ['example.com', 'service.ru', 'cdn.amazonaws.com'],
                                'excluded_entries': ['excluded.example.com'], 'routes': [{'interface': 'wg0'}]}]}
        path.write_text(json.dumps(snapshot), encoding='utf-8')
        before = path.read_bytes()
        self.server.inventory_full_path = path
        code, _, page = self.request(path='/maintenance')
        self.assertEqual(code, 200)
        self.assertIn('сетевые проверки доменов не выполнялись', page)
        self.assertIn('service.ru', page)
        self.assertIn('.ru — проверить как исключение', page)
        self.assertIn('общая платформа', page)
        self.assertIn('vpn&lt;script&gt;', page)
        self.assertNotIn('excluded.example.com', page)
        self.assertIn('Уникальные имена</dt><dd>2', page)
        self.assertIn('href="#group-0"', page)
        self.assertIn('id="group-0"', page)
        self.assertIn('Исключены из обычных проверок', page)
        self.assertIn('Общие платформы и игры', page)
        self.assertIn('Остальные домены', page)
        for name in snapshot['groups'][0]['entries']:
            self.assertEqual(page.count('<code>' + name + '</code>'), 1)
        self.assertIn('исключений: 1; свободных строк по оценке сканера: 296', page)
        self.assertEqual(path.read_bytes(), before)
        self.assertIn('/maintenance', self.request()[2])

    def test_list_maintenance_can_show_saved_ru_removal_without_writing(self):
        root = Path(self.temp.name)
        first, second = root / 'before.json', root / 'after.json'
        before = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                  'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
                  'groups': [{'name': 'vpn', 'entries': ['service.ru', 'example.com'],
                              'excluded_entries': [], 'routes': []}]}
        after = json.loads(json.dumps(before))
        after['created_at'] = '2026-12-04T10:01:00+00:00'
        after['groups'][0]['entries'].remove('service.ru')
        first.write_text(json.dumps(before), encoding='utf-8')
        second.write_text(json.dumps(after), encoding='utf-8')
        self.server.inventory_before_path, self.server.inventory_full_path = first, second
        initial = first.read_bytes(), second.read_bytes()
        code, _, page = self.request(path='/maintenance')
        self.assertEqual(code, 200)
        self.assertIn('обнаружено единственное удаление: service.ru', page)
        self.assertIn('не выполнение удаления', page)
        self.assertEqual((first.read_bytes(), second.read_bytes()), initial)

    def test_list_maintenance_shows_saved_recovery_only_as_manual_hint(self):
        root = Path(self.temp.name)
        path, history = root / 'inventory.json', root / 'recovery.json'
        path.write_text(json.dumps({'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                                    'groups': [{'name': 'vpn', 'entries': ['example.com'],
                                                'excluded_entries': [], 'routes': []}]}), encoding='utf-8')
        now = datetime.now(timezone.utc)
        comparisons = []
        for minutes in (11, 6, 1):
            comparisons.append({'domain': 'example.com', 'started_at': (now - timedelta(minutes=minutes)).isoformat(),
                                'target_address': '8.8.8.8', 'automatic_route_change': False, 'egress_distinct': True,
                                'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': 200}]},
                                                 {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': 200}]}]})
        data = {'network_changes': False, 'automatically_approved': False, 'error_type': None,
                'review': {'network_changes': False, 'automatically_approved': False, 'blocking_confirmed': False},
                'comparisons': comparisons, 'context_label': 'home'}
        history.write_text(json.dumps(data), encoding='utf-8')
        self.server.inventory_full_path, self.server.confirmation_path = path, history
        before = (path.read_bytes(), history.read_bytes())
        code, _, page = self.request(path='/maintenance')
        self.assertEqual(code, 200)
        self.assertIn('разнесённые ответы 2xx', page)
        self.assertIn('удаление не подтверждено', page)
        self.assertEqual((path.read_bytes(), history.read_bytes()), before)
        reference = dict(data, comparisons=[dict(item, domain='check.example', target_address='1.1.1.1')
                                             for item in comparisons])
        paired = dict(data, purpose='recovery', control_series=reference)
        history.write_text(json.dumps(paired), encoding='utf-8')
        self.server.required_controls = ['home', 'wan', 'vpn']
        self.assertIn('Перед удалением проверьте', self.request(path='/maintenance')[2])
        self.server.required_controls = ['home', 'vpn', 'wan']
        self.assertNotIn('Перед удалением проверьте', self.request(path='/maintenance')[2])
        self.server.required_controls = None
        reference['comparisons'][1]['target_address'] = '8.8.8.8'
        history.write_text(json.dumps(paired), encoding='utf-8')
        self.assertNotIn('Перед удалением проверьте', self.request(path='/maintenance')[2])
        history.write_bytes(before[1])
        batch = root / 'batch.json'
        batch_data = {'source_group': 'vpn', 'reason': 'completed', 'network_changes': False,
                      'automatically_approved': False, 'automatic_removal_allowed': False,
                      'actual_route_verified': False, 'snapshot_freshness_verified': False,
                      'eligible_total': 2, 'not_selected': 1, 'skipped_special_or_invalid': 0,
                      'window_offset': 0, 'next_offset': 1,
                      'snapshot_fingerprint': snapshot_fingerprint(json.loads(path.read_text(encoding='utf-8'))),
                      'results': [{'domain': 'example.com', 'state': 'forged', 'error_type': None,
                                   'comparisons': comparisons}]}
        batch.write_text(json.dumps(batch_data), encoding='utf-8')
        self.server.confirmation_path = None
        self.server.maintenance_report_path = batch
        page = self.request(path='/maintenance')[2]
        self.assertIn('отчёт ревизии недоступен', page)
        self.assertNotIn('следующая порция', page.lower())
        self.assertNotIn('в отчёте ревизии разнесённые ответы 2xx', page)
        original = path.read_bytes()
        large = json.loads(original)
        names = ['site%02d.example.com' % n for n in range(31)]
        large['groups'][0]['entries'] = names
        path.write_text(json.dumps(large), encoding='utf-8')
        full = dict(batch_data, eligible_total=31, next_offset=30, snapshot_fingerprint=snapshot_fingerprint(large),
                    results=[{'domain': name, 'error_type': None,
                              'comparisons': [dict(item, domain=name) for item in comparisons]}
                             for name in names[:30]])
        batch.write_text(json.dumps(full), encoding='utf-8')
        self.assertIn('следующая порция', self.request(path='/maintenance')[2].lower())
        full['results'].reverse()
        batch.write_text(json.dumps(full), encoding='utf-8')
        self.assertNotIn('следующая порция', self.request(path='/maintenance')[2].lower())
        path.write_bytes(original)
        batch_data.update(eligible_total=1, not_selected=0, next_offset=None)
        batch.write_text(json.dumps(batch_data), encoding='utf-8')
        page = self.request(path='/maintenance')[2]
        self.assertIn('в отчёте ревизии разнесённые ответы 2xx', page)
        self.assertIn('проверок: 3', page)
        self.assertIn('Записано сравнений 3 из 3', page)
        self.assertIn('Повторные ответы 2xx по обоим путям — 1', page)
        self.assertIn('Проверить вручную · 1', page)
        self.assertIn('Сканер не менял список VPN', page)
        self.assertNotIn('следующая порция', page.lower())
        reversed_pair = dict(batch_data, interfaces=['vpn', 'wan'])
        self.assertEqual(read_maintenance_report(batch, now.isoformat(), reversed_pair)['states']['example.com'],
                         'incomparable')
        for bad in (True, 299, 601):
            with self.assertRaises(ValueError):
                read_maintenance_report(batch, now.isoformat(), dict(batch_data, spacing_seconds=bad))
        strict = dict(batch_data, spacing_seconds=600)
        self.assertNotEqual(read_maintenance_report(batch, now.isoformat(), strict)['states']['example.com'],
                            'repeated_root_responses_review_manually')
        invalid = json.loads(json.dumps(batch_data))
        invalid['results'][0]['comparisons'][1]['egress_distinct'] = False
        batch.write_text(json.dumps(invalid), encoding='utf-8')
        uncertain = read_maintenance_report(batch, now.isoformat())
        self.assertIsNone(uncertain['next_offset'])
        self.assertEqual(uncertain['needs_repeat'], 1)
        invalid = json.loads(json.dumps(batch_data))
        invalid['results'][0]['comparisons'][1]['target_address'] = '1.1.1.1'
        batch.write_text(json.dumps(invalid), encoding='utf-8')
        self.assertIsNone(read_maintenance_report(batch, now.isoformat())['next_offset'])
        denied = json.loads(json.dumps(batch_data))
        for comparison in denied['results'][0]['comparisons']:
            comparison['observations'][0]['attempts'][0]['http_status'] = 403
        batch.write_text(json.dumps(denied), encoding='utf-8')
        denied_review = read_maintenance_report(batch, now.isoformat())
        self.assertIsNone(denied_review['next_offset'])
        self.assertEqual(denied_review['states']['example.com'], 'repeated_difference_review_manually')
        self.assertIn('повторяющийся сбой на первом пути', self.request(path='/maintenance')[2])
        self.server.confirmation_path = history
        conflict = self.request(path='/maintenance')[2]
        self.assertIn('Расхождения между отчётами', conflict)
        self.assertIn('повторить проверку в одинаковых условиях', conflict)
        self.server.confirmation_path = None
        limited = json.loads(json.dumps(batch_data))
        limited['results'][0]['error_type'] = 'RateLimited'
        limited['results'][0]['comparisons'] = limited['results'][0]['comparisons'][:1]
        limited['results'][0]['comparisons'][0]['observations'][0]['attempts'][0]['http_status'] = 429
        batch.write_text(json.dumps(limited), encoding='utf-8')
        self.assertIsNone(read_maintenance_report(batch, now.isoformat())['next_offset'])
        self.assertIn('сервер ответил 429', self.request(path='/maintenance')[2])
        limited['results'][0]['comparisons'][0]['domain'] = 'another.example.com'
        batch.write_text(json.dumps(limited), encoding='utf-8')
        self.assertNotIn('сервер ответил 429', self.request(path='/maintenance')[2])
        limited['results'][0]['comparisons'][0]['domain'] = 'example.com'
        limited['results'][0]['comparisons'][0]['observations'][0]['attempts'][0]['http_status'] = 200
        batch.write_text(json.dumps(limited), encoding='utf-8')
        self.assertNotIn('сервер ответил 429', self.request(path='/maintenance')[2])
        batch.write_text(json.dumps(batch_data), encoding='utf-8')
        altered = json.loads(path.read_text(encoding='utf-8'))
        altered['groups'][0]['entries'].append('other.example.com')
        path.write_text(json.dumps(altered), encoding='utf-8')
        mismatch = self.request(path='/maintenance')[2]
        self.assertIn('Снимок в отчёте не совпал', mismatch)
        self.assertNotIn('Сканер не менял список VPN', mismatch)
        self.assertNotIn('в отчёте ревизии разнесённые ответы 2xx', mismatch)
        self.assertNotIn('следующая порция', mismatch.lower())
        batch_data['reason'] = 'time_limit'
        batch.write_text(json.dumps(batch_data), encoding='utf-8')
        result = read_maintenance_report(batch, now.isoformat())
        self.assertEqual(result['states']['example.com'], 'incomplete')
        self.assertNotIn('в отчёте ревизии разнесённые ответы 2xx', self.request(path='/maintenance')[2])
        self.assertIsNone(result['next_offset'])
        batch_data['reason'] = 'interrupted'
        batch.write_text(json.dumps(batch_data), encoding='utf-8')
        self.assertEqual(read_maintenance_report(batch, now.isoformat())['states']['example.com'], 'incomplete')

    def test_maintenance_resume_preview_validates_saved_history(self):
        root = Path(self.temp.name)
        inventory, report = root / 'inventory.json', root / 'batch.json'
        snap = {'created_at': '2026-12-04T10:00:00+00:00', 'network_changes': False,
                'groups': [{'name': 'vpn', 'entries': ['example.com'], 'excluded_entries': [], 'routes': []}]}
        inventory.write_text(json.dumps(snap), encoding='utf-8')
        now = datetime.now(timezone.utc)
        comparison = {'domain': 'example.com', 'started_at': (now - timedelta(minutes=1)).isoformat(),
                      'target_address': '8.8.8.8', 'automatic_route_change': False, 'egress_distinct': True,
                      'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': 200}]},
                                       {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': 200}]}]}
        data = {'source_group': 'vpn', 'created_at': now.isoformat(), 'reason': 'time_limit',
                'interfaces': ['wan', 'vpn'], 'spacing_seconds': 300, 'network_changes': False,
                'automatically_approved': False, 'automatic_removal_allowed': False,
                'actual_route_verified': False, 'snapshot_freshness_verified': False,
                'eligible_total': 1, 'not_selected': 0, 'skipped_special_or_invalid': 0,
                'window_offset': 0, 'next_offset': None, 'snapshot_fingerprint': snapshot_fingerprint(snap),
                'results': [{'domain': 'example.com', 'error_type': None, 'comparisons': [comparison]}]}
        report.write_text(json.dumps(data), encoding='utf-8')
        self.server.inventory_full_path, self.server.maintenance_report_path = inventory, report
        before = (inventory.read_bytes(), report.read_bytes())
        page = self.request(path='/maintenance')[2]
        self.assertIn('осталось сравнений: 2', page)
        self.assertIn('Сохранённые сравнения · <strong>33%', page)
        self.assertIn('Без записи — 2', page)
        self.assertIn('Сохранено сравнений 1 из 3', page)
        self.assertIn('Промежуточный итог', page)
        self.assertIn('Недостаточно данных · 1', page)
        self.assertNotIn('Проверить вручную ·', page)
        self.assertEqual((inventory.read_bytes(), report.read_bytes()), before)
        for error, label in [('TimeoutExpired', 'истекло время всего сравнения'),
                             ('private-error-details', 'проверка завершилась ошибкой')]:
            data['results'][0]['error_type'] = error
            report.write_text(json.dumps(data), encoding='utf-8')
            partial = self.request(path='/maintenance')[2]
            self.assertIn(label, partial)
            self.assertNotIn('private-error-details', partial)
        data['results'][0]['error_type'] = None
        data['results'][0]['comparisons'].append(comparison)
        report.write_text(json.dumps(data), encoding='utf-8')
        page = self.request(path='/maintenance')[2]
        self.assertIn('не прошло проверку сохранённых данных', page)
        self.assertNotIn('осталось сравнений:', page)

    def test_dns_overlap_page_reads_only_configured_reports(self):
        root = Path(self.temp.name)
        paths = [root / 'first.json', root / 'second.json']
        for path, name in zip(paths, ['first.service.example', 'second.example']):
            data = {'domain': name, 'question_type': 'A', 'created_at': '2026-12-12T10:00:00+00:00',
                    'network_changes': False, 'automatic_route_change': False, 'results': [
                        {'resolver': '192.168.1.1', 'result': {'rcode': 0, 'truncated': False, 'addresses': ['1.1.1.1']}},
                        {'resolver': '8.8.8.8', 'result': {'rcode': 0, 'truncated': False, 'addresses': []}}]}
            path.write_text(json.dumps(data), encoding='utf-8')
        self.server.dns_overlap_paths, self.server.dns_overlap_resolver = paths, '192.168.1.1'
        self.assertIn('/dns-overlap', self.request()[2])
        before = [path.read_bytes() for path in paths]
        code, _, page = self.request(path='/dns-overlap')
        self.assertEqual(code, 200)
        self.assertIn('first.service.example', page)
        self.assertIn('резолвер 192.168.1.1', page)
        self.assertIn('1.1.1.1', page)
        self.assertIn('Интервал между пробами: 0.0 с', page)
        self.assertIn('Маршрут не проверен', page)
        self.assertEqual(before, [path.read_bytes() for path in paths])
        self.request(path='/manual')
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, preview = self.request('POST', '/selection', headers=headers,
                                        body='token=' + self.server.pending_selection + '&manual_domain=first.service.example')
        self.assertEqual(code, 200)
        self.assertIn('обнаружен общий адрес с другим доменом', preview)
        self.request(path='/manual')
        _, _, parent_preview = self.request('POST', '/selection', headers=headers,
                                           body='token=' + self.server.pending_selection + '&manual_domain=service.example')
        self.assertIn('обнаружен общий адрес с другим доменом', parent_preview)
        paths[1].write_text('{}', encoding='utf-8')
        self.assertEqual(self.request(path='/dns-overlap')[0], 503)

    def test_managed_group_is_read_only_and_invalid_files_are_visible(self):
        root = Path(self.temp.name)
        declaration, first, second = root / 'declaration.json', root / 'first.json', root / 'second.json'
        declaration.write_text(json.dumps({'version': 1, 'group': 'scanner', 'interface': 'Wireguard0',
                                           'entries': ['example.com']}), encoding='utf-8')
        snapshot = {'created_at': '2026-01-01T10:00:00+00:00', 'network_changes': False,
                    'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
                    'groups': [{'name': 'scanner', 'entries': ['example.com'], 'excluded_entries': [],
                                'routes': [{'interface': 'Wireguard0'}]}]}
        first.write_text(json.dumps(snapshot), encoding='utf-8')
        snapshot['created_at'] = '2026-01-01T10:01:00+00:00'
        second.write_text(json.dumps(snapshot), encoding='utf-8')
        self.server.inventory_before_path = first
        self.server.inventory_full_path = second
        self.server.managed_declaration_path = declaration
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn('Проверка отдельной группы', page)
        self.assertIn('Два снимка совпадают в проверенных текстовых полях', page)
        self.assertIn('Запись настроек недоступна', page)
        self.assertIn('автоматическая запись ещё не реализована', page)
        declaration.write_text('{bad json', encoding='utf-8')
        self.assertIn('Не удалось прочитать данные; состояние не подтверждено', self.request()[2])

    def test_managed_declaration_requires_two_snapshots(self):
        with self.assertRaises(ValueError):
            Dashboard(self.queue, managed_declaration_path='missing.json')

    def test_managed_group_display_rejects_oversized_snapshots(self):
        root = Path(self.temp.name)
        declaration, first, second = root / 'declaration.json', root / 'first.json', root / 'second.json'
        declaration.write_text(json.dumps({'version': 1, 'group': 'scanner', 'interface': 'Wireguard0',
                                           'entries': []}), encoding='utf-8')
        snapshot = {'created_at': '2026-01-01T10:00:00+00:00', 'network_changes': False,
                    'source_commands': ['show rc object-group fqdn', 'show rc dns-proxy route'],
                    'groups': [{'name': 'scanner', 'entries': ['d%d.example' % n for n in range(5001)],
                                'excluded_entries': [], 'routes': [{'interface': 'Wireguard0'}]}]}
        first.write_text(json.dumps(snapshot), encoding='utf-8')
        second.write_text(json.dumps(snapshot), encoding='utf-8')
        self.server.inventory_before_path = first
        self.server.inventory_full_path = second
        self.server.managed_declaration_path = declaration
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn('Не удалось прочитать данные; состояние не подтверждено', page)

    def test_panel_does_not_schedule_check_after_oldest_evidence_expires(self):
        now = datetime.now(timezone.utc)
        first = (now - timedelta(seconds=200)).isoformat()
        latest = (now - timedelta(seconds=1)).isoformat()
        evidence = [{'started_at': t, 'first_outcome': 'http_denied', 'second_statuses': [200],
                     'egress_distinct': True} for t in (first, latest)]
        data = {'domain': 'example.com', 'state': 'waiting_for_spacing', 'failure_kind': 'http_denied',
                'first_interface': 'wan', 'second_interface': 'vpn', 'comparison_count': 2,
                'earliest_started_at': first, 'latest_started_at': latest, 'last_first_interface_root_2xx_at': None,
                'minimum_gap_seconds': 300, 'max_age_seconds': 300, 'evidence': evidence,
                'network_changes': False, 'automatically_approved': False, 'blocking_confirmed': False}
        path = Path(self.temp.name) / 'confirmation.json'
        path.write_text(json.dumps(data), encoding='utf-8')
        result = read_confirmation(path)
        self.assertFalse(result['display_stale'])
        self.assertIsNone(result['display_next_check'])

    def test_saved_confirmation_is_marked_stale_and_never_approved(self):
        path = Path(self.temp.name) / 'confirmation.json'
        self.server.confirmation_path = path
        data = {'domain': 'example.com', 'state': 'repeated_difference_manual_review',
                'first_interface': 'wan', 'second_interface': 'vpn', 'comparison_count': 2,
                'earliest_started_at': (datetime.now(timezone.utc) - timedelta(hours=2, minutes=5)).isoformat(),
                'latest_started_at': (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(),
                'minimum_gap_seconds': 300, 'max_age_seconds': 3600,
                'network_changes': False, 'automatically_approved': False, 'blocking_confirmed': False}
        path.write_text(json.dumps(data), encoding='utf-8')
        _, _, page = self.request()
        self.assertIn('оценка устарела', page)
        self.assertNotIn('Повторяющееся отличие — только для ручной проверки', page)
        data['latest_started_at'] = datetime.now(timezone.utc).isoformat()
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('оценка устарела', self.request()[2])
        data['earliest_started_at'] = (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat()
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Исходные сравнения отсутствуют — вывод не проверен', self.request()[2])
        def comparison(timestamp):
            return {'domain': 'example.com', 'started_at': timestamp, 'target_address': '8.8.8.8',
                    'automatic_route_change': False, 'egress_distinct': True,
                    'observations': [{'interface': 'wan', 'egress_stable': True, 'attempts': [{'http_status': 403}]},
                                     {'interface': 'vpn', 'egress_stable': True, 'attempts': [{'http_status': 200}]}]}
        envelope = {'review': data, 'comparisons': [comparison(data['earliest_started_at']),
                                                    comparison(data['latest_started_at'])], 'error_type': None,
                    'network_changes': False, 'automatically_approved': False, 'context_label': 'home'}
        path.write_text(json.dumps(envelope), encoding='utf-8')
        envelope_page = self.request()[2]
        self.assertIn('Повторяющееся отличие — только для ручной проверки', envelope_page)
        self.assertIn('Отдельные проверки', envelope_page)
        self.assertIn('Пользовательская метка сети: home', envelope_page)
        self.assertIn('первый — HTTP-отказ (403); второй — 200', envelope_page)
        envelope['context_label'] = '<script>'
        path.write_text(json.dumps(envelope), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])
        envelope['context_label'] = 'home'
        del envelope['error_type']
        path.write_text(json.dumps(envelope), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])
        envelope['error_type'] = 'OSError'
        path.write_text(json.dumps(envelope), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])
        envelope['error_type'] = None
        envelope['review']['blocking_confirmed'] = True
        path.write_text(json.dumps(envelope), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])
        envelope['review']['blocking_confirmed'] = False
        envelope['review']['target_route_verified'] = True
        path.write_text(json.dumps(envelope), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])
        envelope['review']['target_route_verified'] = False
        envelope['review']['same_network_verified'] = True
        path.write_text(json.dumps(envelope), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])
        envelope['review']['same_network_verified'] = False
        data['automatically_approved'] = True
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])
        data['automatically_approved'] = False
        data['comparison_count'] = 1
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])
        data['state'] = 'waiting_for_spacing'
        data['earliest_started_at'] = data['latest_started_at']
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertNotIn('Рекомендуемое время следующей проверки', self.request()[2])

    def test_selection_warns_about_recent_first_interface_response(self):
        self.queue.write_text(json.dumps({'candidates': []}), encoding='utf-8')
        path = Path(self.temp.name) / 'confirmation.json'
        self.server.confirmation_path = path
        now = datetime.now(timezone.utc).isoformat()
        data = {'domain': 'example.com', 'state': 'first_interface_root_responded_latest',
                'first_interface': 'wan', 'second_interface': 'vpn', 'comparison_count': 1,
                'earliest_started_at': now, 'latest_started_at': now, 'minimum_gap_seconds': 300,
                'max_age_seconds': 3600, 'network_changes': False, 'automatically_approved': False,
                'blocking_confirmed': False}
        path.write_text(json.dumps(data), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&manual_domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('В сохранённой оценке без подробностей указан HTTP 2xx', page)
        self.assertIn('Возможно, сбой прошёл; проверь доступ заново', page)
        self.assertIn('Маршрут и работа всего сервиса не подтверждены', page)

    def test_confirmation_with_contradictory_evidence_is_rejected(self):
        path = Path(self.temp.name) / 'confirmation.json'
        self.server.confirmation_path = path
        now = datetime.now(timezone.utc)
        first, last = (now - timedelta(minutes=6)).isoformat(), (now - timedelta(minutes=1)).isoformat()
        data = {'domain': 'example.com', 'state': 'repeated_difference_manual_review',
                'first_interface': 'wan', 'second_interface': 'vpn', 'comparison_count': 2,
                'earliest_started_at': first, 'latest_started_at': last, 'minimum_gap_seconds': 300,
                'max_age_seconds': 3600, 'network_changes': False, 'automatically_approved': False,
                'blocking_confirmed': False, 'failure_kind': 'http_denied',
                'last_first_interface_root_2xx_at': last,
                'evidence': [{'started_at': first, 'first_outcome': 'http_denied', 'second_statuses': [200], 'egress_distinct': True},
                             {'started_at': last, 'first_outcome': 'root_2xx', 'second_statuses': [200], 'egress_distinct': True}]}
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])

    def test_summary_evidence_without_raw_comparisons_is_never_treated_as_verified(self):
        path = Path(self.temp.name) / 'confirmation.json'
        self.server.confirmation_path = path
        now = datetime.now(timezone.utc)
        first, last = (now - timedelta(minutes=6)).isoformat(), (now - timedelta(minutes=1)).isoformat()
        data = {'domain': 'example.com', 'state': 'repeated_difference_manual_review',
                'first_interface': 'wan', 'second_interface': 'vpn', 'comparison_count': 2,
                'earliest_started_at': first, 'latest_started_at': last, 'minimum_gap_seconds': 300,
                'max_age_seconds': 3600, 'network_changes': False, 'automatically_approved': False,
                'blocking_confirmed': False, 'failure_kind': 'http_denied', 'last_first_interface_root_2xx_at': None,
                'evidence': [{'started_at': first, 'first_outcome': 'http_denied', 'second_statuses': [200], 'egress_distinct': True},
                             {'started_at': last, 'first_outcome': 'http_denied', 'second_statuses': [200], 'egress_distinct': True}]}
        path.write_text(json.dumps(data), encoding='utf-8')
        page = self.request()[2]
        self.assertIn('Исходные сравнения отсутствуют — вывод не проверен', page)
        self.assertNotIn('Повторяющееся отличие — только для ручной проверки', page)
        data['evidence'][0]['first_statuses'] = [200]
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать оценку', self.request()[2])

    def test_incomplete_confirmation_explains_safe_reason_without_approval(self):
        path = Path(self.temp.name) / 'confirmation.json'
        self.server.confirmation_path = path
        data = {'review': None, 'comparisons': [], 'error_type': 'IncomparableComparisons',
                'network_changes': False, 'automatically_approved': False}
        path.write_text(json.dumps(data), encoding='utf-8')
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn('адрес назначения или интерфейсы изменились', page)
        self.assertIn('Оснований для вывода нет', page)
        self.assertNotIn('Повторяющееся отличие — только для ручной проверки', page)
        data['error_type'] = '<script>'
        path.write_text(json.dumps(data), encoding='utf-8')
        page = self.request()[2]
        self.assertIn('неизвестная ошибка', page)
        self.assertNotIn('<script>', page)

    def test_bounded_server_stops_at_deadline(self):
        class Fake:
            calls = 0
            def handle_request(self):
                self.calls += 1
        server = Fake()
        ticks = iter([10, 10, 10.5, 11])
        serve_bounded(server, 1, clock=lambda: next(ticks))
        self.assertEqual(server.calls, 2)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.queue = Path(self.temp.name) / "queue.json"
        self.log = Path(self.temp.name) / "observer.log"
        self.log.write_text("тест <script>\n", encoding="utf-8")
        self.write_queue(["first.example", "service.ru"])
        self.server = Dashboard(self.queue, log_path=self.log)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def write_queue(self, domains):
        data = {"candidates": [{"domain": name, "all_results": {"tcp_error": 2}} for name in domains]}
        self.queue.write_text(json.dumps(data), encoding="utf-8")

    def request(self, method="GET", path="/", headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            headers = dict(headers or {})
            if "Authorization" not in headers:
                token = base64.b64encode(("viewer:" + self.server.password).encode("ascii")).decode("ascii")
                headers["Authorization"] = "Basic " + token
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.getheaders(), response.read().decode("utf-8")
        finally:
            connection.close()

    def test_queue_is_read_only_and_refreshed(self):
        code, headers, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn("first.example", page)
        self.assertNotIn("service.ru", page)
        self.assertIn("Состояние процесса сканера не определяется", page)
        self.assertIn("тест &lt;script&gt;", page)
        self.assertNotIn("тест <script>", page)
        self.assertIn("Журнал может включать и .ru", page)
        self.assertEqual(dict(headers).get("Cache-Control"), "no-store")
        self.assertNotIn('http-equiv="refresh"', page)
        self.write_queue(["second.example"])
        self.assertIn("second.example", self.request()[2])

    def test_demo_cannot_open_proposal_form(self):
        demo = Path('examples/demo-queue.json').read_text(encoding='utf-8')
        self.queue.write_text(demo, encoding='utf-8')
        code, _, page = self.request(path='/selection')
        self.assertEqual(code, 403)
        self.assertIn('Выбор для импорта отключён', page)
        self.assertIsNone(self.server.pending_selection)

    def test_inventory_summary_is_read_only_bounded_and_escaped(self):
        summary = Path(self.temp.name) / 'summary.json'
        self.server.inventory_path = summary
        data = {'created_at': '<script>', 'network_changes': False,
                'groups': [{'entry_count': 4, 'ru_count': 2, 'route_count': 1}]}
        summary.write_text(json.dumps(data), encoding='utf-8')
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn('записей .ru: 2', page)
        self.assertIn('&lt;script&gt;', page)
        self.assertIn('не проверка фактического маршрута', page)
        data['groups'][0]['ru_count'] = 5
        summary.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать снимок', self.request()[2])
        self.assertIn('first.example', self.request()[2])

    def test_full_inventory_is_optional_private_and_escaped(self):
        path = Path(self.temp.name) / 'full.json'
        self.server.inventory_full_path = path
        data = {'created_at': 'then', 'network_changes': False,
                'groups': [{'name': '<group>', 'entries': ['site.ru', '<unsafe>'],
                            'excluded_entries': ['excluded.example'],
                            'routes': [{'interface': '<vpn>'}]}]}
        path.write_text(json.dumps(data), encoding='utf-8')
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn('&lt;group&gt;', page)
        self.assertIn('&lt;unsafe&gt;', page)
        self.assertIn('&lt;vpn&gt;', page)
        self.assertIn('site.ru', page)  # Existing routes, not VPN proposals.
        self.assertIn('Записи .ru найдены в списках', page)
        self.assertNotIn('<unsafe>', page)
        code, _, filtered = self.request(path='/?q=site.ru')
        self.assertEqual(code, 200)
        self.assertIn('site.ru', filtered)
        self.assertNotIn('&lt;unsafe&gt;', filtered)
        self.assertIn('совпало записей: 1 из 2', filtered)
        data['groups'][0]['entries'] = ['duplicate', 'duplicate']
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать полный снимок', self.request()[2])
        self.assertIn('first.example', self.request()[2])

    def test_both_inventory_modes_are_rejected(self):
        with self.assertRaises(ValueError):
            Dashboard(self.queue, inventory_path='summary', inventory_full_path='full')

    def test_capacity_counters_are_shown_as_historical(self):
        event = {'pid': 123, 'identity': None, 'mode': 'passive', 'skipped_capacity': {'queries': 4, 'dns_replies': 2}}
        self.log.write_text('2026-11-30 12:00:00 heartbeat - ' + json.dumps(event), encoding='utf-8')
        _, _, page = self.request()
        self.assertIn('Пропущено из-за заполнения кэша с запуска: запросов 4, ответов 2', page)
        self.assertIn('пассивный, без активных проверок доменов', page)

    def test_traffic_counters_are_shown_as_historical_and_incomplete(self):
        event = {'pid': 123, 'identity': None, 'mode': 'passive',
                 'traffic_counts': {'packets': 20, 'dns_queries': 5, 'dns_errors': 3, 'matched_dns_errors': 1}}
        self.log.write_text('2026-11-30 12:00:00 heartbeat - ' + json.dumps(event), encoding='utf-8')
        _, _, page = self.request()
        self.assertIn('В последней служебной записи с запуска: пакетов 20', page)
        self.assertIn('Возможны повторы и пропуски', page)

    def test_rate_limit_reason_is_visible(self):
        event = {'pid': 123, 'identity': None, 'reason': 'packet_rate_limit'}
        self.log.write_text('2026-11-30 12:00:00 stopped - ' + json.dumps(event), encoding='utf-8')
        _, _, page = self.request()
        self.assertIn('остановка из-за высокой частоты пакетов', page)

    def test_domain_search_shows_suffix_overlap_without_modifying_snapshot(self):
        path = Path(self.temp.name) / 'full.json'
        self.server.inventory_full_path = path
        data = {'created_at': 'then', 'network_changes': False,
                'groups': [{'name': 'vpn', 'entries': ['example.com', 'notexample.com'], 'excluded_entries': [],
                            'routes': [{'interface': 'Wireguard0'}]}]}
        path.write_text(json.dumps(data), encoding='utf-8')
        code, _, page = self.request(path='/?q=sub.example.com')
        self.assertEqual(code, 200)
        self.assertIn('Пересечения для sub.example.com', page)
        self.assertIn('родительские записи — example.com', page)
        self.assertIn('Текстовый обзор снимка', page)
        _, _, raw_page = self.request(path='/?q=example.com')
        self.assertIn('возможный суффикс без точки — notexample.com', raw_page)
        self.assertEqual(json.loads(path.read_text(encoding='utf-8')), data)
        _, _, ru_page = self.request(path='/?q=example.ru')
        self.assertNotIn('Пересечения для example.ru', ru_page)

    def test_inventory_audit_details_escape_names(self):
        path = Path(self.temp.name) / 'full.json'
        self.server.inventory_full_path = path
        data = {'created_at': 'then', 'network_changes': False,
                'groups': [{'name': '<vpn>', 'entries': ['example.ru', 'example.com', 'child.example.com'],
                            'excluded_entries': [], 'routes': [{'interface': 'Wireguard0'}]}]}
        path.write_text(json.dumps(data), encoding='utf-8')
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn('Родитель и поддомен: 1', page)
        self.assertIn('example.com → child.example.com', page)
        self.assertIn('&lt;vpn&gt;', page)
        self.assertNotIn('<vpn>', page)

    def test_dns_comparison_is_local_and_rejects_ru(self):
        path = Path(self.temp.name) / 'dns.json'
        self.server.dns_result_path = path
        data = {'domain': 'example.com', 'resolver': '1.1.1.1', 'created_at': 'then', 'question_type': 'A', 'network_changes': False,
                'results': [{'interface': '<wan>', 'result': {'rcode': 0, 'truncated': False, 'answers_validated': False}},
                            {'interface': 'vpn', 'error': 'TimeoutError'}]}
        path.write_text(json.dumps(data), encoding='utf-8')
        status, _, page = self.request()
        self.assertEqual(status, 200)
        self.assertIn('Сохранённое сравнение DNS', page)
        self.assertIn('резолвер: 1.1.1.1', page)
        self.assertIn('&lt;wan&gt;: код DNS: 0', page)
        self.assertIn('vpn: ошибка: TimeoutError', page)
        data['dns_advice'] = dict(state='dns_path_disagreement')
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertNotIn('Сначала проверьте DNS', self.request()[2])
        data['results'][0]['result'].update(public_answer=True, advertised_answer_count=2)
        data['results'][1] = dict(interface='vpn', result=dict(rcode=3, truncated=False,
                                  answers_validated=False, advertised_answer_count=0, public_answer=False))
        path.write_text(json.dumps(data), encoding='utf-8')
        rendered = self.request()[2]
        self.assertIn('Сначала проверьте DNS', rendered)
        self.assertIn('&lt;wan&gt;', rendered)
        self.assertNotIn('<wan>', rendered)
        for item in data['results']:
            item['tls_result'] = dict(data['results'][0]['result'])
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Защищённый DNS вернул публичный адрес по обоим путям', self.request()[2])
        now = datetime.now(timezone.utc)
        data['created_at'] = now.isoformat()
        data['rounds'] = [dict(data, created_at=(now - timedelta(minutes=m)).isoformat()) for m in (10, 5, 0)]
        path.write_text(json.dumps(data), encoding='utf-8')
        history = self.request()[2]
        self.assertIn('во всех трёх раундах', history)
        self.assertIn('Раунд 3', history)
        report_url = '/dns-report/' + hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertIn(report_url, history)
        status, headers, standalone = self.request(path=report_url)
        self.assertEqual(status, 200)
        self.assertIn('dns-comparison.html', dict(headers)['Content-Disposition'])
        self.assertIn('Раунд 3', standalone)
        self.assertIn('&lt;wan&gt;', standalone)
        self.assertIn("default-src 'none'", standalone)
        for hidden in ('<script', '<form', '<wan>', self.server.password, 'href=', 'src='):
            self.assertNotIn(hidden, standalone)
        self.assertEqual(history.count('получен публичный адрес'), 3)
        data['rounds'][1]['results'] = [dict(interface='<wan>', error='TimeoutError'), data['results'][1]]
        path.write_text(json.dumps(data), encoding='utf-8')
        history = self.request()[2]
        self.assertIn('Разница в DNS непостоянна', history)
        self.assertEqual(self.request(path=report_url)[0], 409)
        self.assertNotIn('Сначала проверьте DNS', history)
        data['domain'] = 'example.ru'
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать результат', self.request()[2])

    def test_dns_answer_comparison_is_untrusted_and_bounded(self):
        path = Path(self.temp.name) / 'answers.json'
        self.server.dns_answers_path = path
        data = {'domain': 'example.com', 'created_at': 'then', 'network_changes': False, 'automatic_route_change': False,
                'results': [{'resolver': '192.168.1.1', 'result': {'rcode': 0, 'truncated': False, 'addresses': ['1.2.3.4']}},
                            {'resolver': '9.9.9.9', 'error': 'TimeoutError'}]}
        path.write_text(json.dumps(data), encoding='utf-8')
        _, _, page = self.request()
        self.assertIn('Сохранённые ответы DNS', page)
        self.assertIn('192.168.1.1: код DNS: 0; адреса: 1.2.3.4', page)
        self.assertIn('не доказывает подмену', page)
        data['results'][0]['result']['rcode'] = 3
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать результат', self.request()[2])
        data['results'][0]['result']['rcode'] = 0
        data['question_type'] = 'AAAA'
        data['results'][0]['result']['addresses'] = ['2001:4860:4860::8888']
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('2001:4860:4860::8888', self.request()[2])
        data['results'][0]['result']['addresses'] = ['<invalid>']
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать результат', self.request()[2])

    def test_runtime_fqdn_report_is_read_only_and_validated(self):
        path = Path(self.temp.name) / 'runtime.json'
        data = {'created_at': '2026-12-12T10:00:00+00:00', 'network_changes': False, 'target_address': '8.8.8.8',
                'matches': [{'policy': 'default', 'group': 'vpn-list', 'domain': 'cdn.example.com',
                             'parent': 'example.com'}], 'total_matches': 1, 'matches_truncated': False,
                'malformed_matching_or_address_lines': 0}
        path.write_text(json.dumps(data), encoding='utf-8')
        self.server.fqdn_runtime_path = path
        before = path.read_bytes()
        page = self.request()[2]
        self.assertIn('cdn.example.com', page)
        self.assertIn('маршрут соединения не проверен', page)
        self.assertEqual(path.read_bytes(), before)
        dns_path = Path(self.temp.name) / 'dns.json'
        dns_data = {'domain': 'cdn.example.com', 'question_type': 'A', 'created_at': '2026-12-12T10:00:00+00:00',
                    'network_changes': False, 'automatic_route_change': False,
                    'results': [{'resolver': '192.168.1.1', 'result': {'rcode': 0, 'truncated': False, 'addresses': ['8.8.8.8']}},
                                {'resolver': '8.8.8.8', 'result': {'rcode': 0, 'truncated': False, 'addresses': []}}]}
        dns_path.write_text(json.dumps(dns_data), encoding='utf-8')
        self.server.dns_answers_path = dns_path
        self.request(path='/manual')
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, preview = self.request('POST', '/selection', headers=headers,
                                        body='token=' + self.server.pending_selection + '&manual_domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('содержит адрес, найденный в сохранённой таблице', preview)
        dns_data['results'][0]['result']['addresses'] = ['1.1.1.1']
        dns_path.write_text(json.dumps(dns_data), encoding='utf-8')
        self.request(path='/manual')
        _, _, preview = self.request('POST', '/selection', headers=headers,
                                     body='token=' + self.server.pending_selection + '&manual_domain=example.com')
        self.assertNotIn('содержит адрес, найденный в сохранённой таблице', preview)
        data['matches'][0]['domain'] = '<script>'
        path.write_text(json.dumps(data), encoding='utf-8')
        page = self.request()[2]
        self.assertIn('Не удалось прочитать результат', page)
        self.assertNotIn('<script>', page)

    def test_connection_delta_displays_bounded_partial_rate(self):
        path = Path(self.temp.name) / 'delta.json'
        data = {'interval_seconds_supplied': 10, 'matched_reply_bytes': {'wan': 1000}, 'matched_flows': {'wan': 1},
                'matched_reply_bits_per_second': {'wan': 800}, 'new_flows': 1, 'ended_flows': 2,
                'counter_decreases': 0, 'unclassified_matched_flows': 0, 'malformed_lines': [0, 0],
                'network_changes': False}
        path.write_text(json.dumps(data), encoding='utf-8')
        self.server.connection_delta_path = path
        before = path.read_bytes()
        page = self.request()[2]
        self.assertIn('wan: 800 бит/с', page)
        self.assertIn('интервал', page.lower())
        self.assertEqual(path.read_bytes(), before)
        data['matched_reply_bits_per_second']['wan'] = 9999
        path.write_text(json.dumps(data), encoding='utf-8')
        page = self.request()[2]
        self.assertIn('Не удалось прочитать сравнение', page)
        self.assertNotIn('9999 бит/с', page)

    def test_connection_hint_is_read_only_and_invalid_values_are_refused(self):
        path = Path(self.temp.name) / 'hint.json'
        self.server.connection_hint_path = path
        data = {'matched_by_translation': {'vpn': {'flows': 1, 'reply_bytes_lifetime': 12000}},
                'unmatched_flows': 0, 'ambiguous_flows': 0, 'malformed_entries': 0,
                'created_at': '2026-12-02T17:00:00+00:00',
                'network_changes': False, 'actual_egress_verified': False}
        path.write_text(json.dumps(data), encoding='utf-8')
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn('vpn: соединений 1', page)
        self.assertIn('2026-12-02T17:00:00+00:00', page)
        self.assertIn('счётчики накопительные', page.lower())
        self.assertIn('Метки и адреса интерфейсов заданы пользователем', page)
        data['matched_by_translation']['vpn']['flows'] = True
        path.write_text(json.dumps(data), encoding='utf-8')
        self.assertIn('Не удалось прочитать сводку', self.request()[2])

    def test_optional_refresh_is_bounded(self):
        self.server.refresh_seconds = 30
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn('http-equiv="refresh" content="30"', page)
        self.assertIn("Наблюдатель не запускается из панели", page)
        with self.assertRaises(ValueError):
            Dashboard(self.queue, refresh_seconds=1)

    def test_other_hosts_paths_and_post_are_rejected(self):
        self.assertEqual(self.request(headers={"Host": "example.com"})[0], 400)
        self.assertEqual(self.request(path="/../../queue.json")[0], 404)
        self.assertEqual(self.request(method="POST")[0], 405)

    def test_control_requires_confirmation_origin_and_unchanged_instance(self):
        event = {'pid': 123, 'identity': {'boot_id': 'a' * 32, 'start_ticks': 42}, 'control_token': 'b' * 32}
        self.log.write_text('2026-11-30 12:00:00 heartbeat - ' + json.dumps(event), encoding='utf-8')
        self.server.control_dir = Path(self.temp.name)
        with patch('dashboard.eligible_instance', return_value=True), \
             patch('dashboard.open_control_dir', side_effect=lambda _: os.open(os.devnull, os.O_RDONLY)), \
             patch('dashboard.request_stop') as stop:
            self.assertIn('Остановить наблюдатель', self.request()[2])
            code, response_headers, _ = self.request(path='/control')
            self.assertEqual(code, 200)
            self.assertEqual(dict(response_headers)['Referrer-Policy'], 'same-origin')
            token = self.server.pending_stop[0]
            body = 'token=' + token
            headers = {'Content-Type': 'application/x-www-form-urlencoded'}
            self.assertEqual(self.request('POST', '/stop', headers=headers, body=body)[0], 403)
            stop.assert_not_called()
            headers['Origin'] = 'http://127.0.0.1:' + str(self.server.server_port)
            self.assertEqual(self.request('POST', '/stop', headers=headers, body=body)[0], 200)
            stop.assert_called_once()
            self.assertIn('Ожидание подтверждения', self.request(path='/stop-status')[2])
            stopped = dict(event, reason='control')
            self.log.write_text('2026-11-30 12:00:01 stopped - ' + json.dumps(stopped), encoding='utf-8')
            with patch('dashboard.instance_ended', return_value=False):
                page = self.request(path='/stop-status')[2]
                self.assertIn('Ожидание подтверждения', page)
                self.assertIn('Запись об остановке найдена, но завершение процесса ещё не подтверждено', page)
            with patch('dashboard.instance_ended', return_value=None):
                self.assertIn('завершение процесса ещё не подтверждено', self.request(path='/stop-status')[2])
            with patch('dashboard.instance_ended', return_value=True):
                self.assertIn('Остановка подтверждена', self.request(path='/stop-status')[2])
            self.assertEqual(self.request('POST', '/stop', headers=headers, body=body)[0], 403)

            self.log.write_text('2026-11-30 12:00:00 heartbeat - ' + json.dumps(event), encoding='utf-8')
            self.assertEqual(self.request(path='/control')[0], 200)
            old = self.server.pending_stop[0]
            event['control_token'] = 'c' * 32
            self.log.write_text('2026-11-30 12:01:00 heartbeat - ' + json.dumps(event), encoding='utf-8')
            self.assertEqual(self.request('POST', '/stop', headers=headers, body='token=' + old)[0], 409)
            self.assertEqual(stop.call_count, 1)

    def test_control_remains_accessible_if_queue_file_is_missing(self):
        self.server.control_dir = Path(self.temp.name)
        self.queue.unlink()
        self.assertIn('/control', self.request()[2])
        self.assertEqual(self.request(path='/control')[0], 200)

    def test_selection_preview_never_selects_ru_or_changes_queue(self):
        data = {'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only'},
                               {'domain': 'example.ru', 'decision': 'manual_review_only'}]}
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        code, headers, page = self.request(path='/selection')
        self.assertEqual(code, 200)
        self.assertEqual(dict(headers)['Referrer-Policy'], 'same-origin')
        self.assertIn('value="example.com"', page)
        self.assertNotIn('value="example.ru"', page)
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        body = 'token=' + token + '&domain=example.com'
        code, _, page = self.request('POST', '/selection', headers=headers, body=body)
        self.assertEqual(code, 200)
        self.assertIn('example.com</textarea>', page)
        self.assertIn('Настройки не изменены', page)
        self.assertIn('Серия повторных проверок не подключена', page)
        self.assertEqual(json.loads(self.queue.read_text(encoding='utf-8')), data)
        self.assertEqual(self.request('POST', '/selection', headers=headers, body=body)[0], 403)

    def test_selection_warns_when_confirmation_covers_another_domain(self):
        self.queue.write_text(json.dumps({'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only'}]}), encoding='utf-8')
        self.server.confirmation_path = Path(self.temp.name) / 'confirmation.json'
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        with patch('dashboard.read_confirmation', return_value={'domain': 'other.example'}):
            code, _, page = self.request('POST', '/selection', headers=headers, body='token=' + token + '&domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('серия относится к другому домену', page)

    def test_selection_warns_about_last_recorded_response_without_claiming_recovery(self):
        self.queue.write_text(json.dumps({'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only',
                                                        'last_result': 'responded'}]}), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers, body='token=' + token + '&domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('последней записи журнала зафиксирован HTTP-ответ', page)
        self.assertIn('не проверка текущего доступа или маршрута', page)
        self.assertIn('Порядок времени записей не подтверждён', page)
        self.assertIn('последняя строка не обязательно является самой свежей', page)

    def test_selection_warns_when_last_mixed_attempt_received_2xx(self):
        self.queue.write_text(json.dumps({'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only',
                                                        'last_result': 'http_mixed_results',
                                                        'last_attempt_http_status': 200}]}), encoding='utf-8')
        self.assertIn('последняя основная попытка: заголовок HTTP 200', self.request(path='/selection')[2])
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        body = 'token=' + self.server.pending_selection + '&domain=example.com'
        code, _, page = self.request('POST', '/selection', headers=headers, body=body)
        self.assertEqual(code, 200)
        self.assertIn('последняя основная попытка получила заголовок 2xx', page)
        self.assertIn('Это не подтверждает текущий доступ', page)

    def test_selection_does_not_present_one_domains_review_as_covering_others(self):
        self.queue.write_text(json.dumps({'candidates': [
            {'domain': 'example.com', 'decision': 'manual_review_only'},
            {'domain': 'other.example', 'decision': 'manual_review_only'}]}), encoding='utf-8')
        self.server.confirmation_path = Path(self.temp.name) / 'confirmation.json'
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        review = {'domain': 'example.com', 'state': 'repeated_difference_manual_review',
                  'display_stale': False, 'evidence_unavailable': False}
        with patch('dashboard.read_confirmation', return_value=review):
            code, _, page = self.request('POST', '/selection', headers=headers,
                                         body='token=' + token + '&domain=example.com&domain=other.example')
        self.assertEqual(code, 200)
        self.assertIn('не доказательство блокировки или маршрута', page)
        self.assertIn('остальные домены отдельно не проверены', page)

    def test_selection_warns_about_earlier_recovery_followed_by_failures(self):
        self.queue.write_text(json.dumps({'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only'}]}), encoding='utf-8')
        self.server.confirmation_path = Path(self.temp.name) / 'confirmation.json'
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        review = {'domain': 'example.com', 'state': 'inconclusive', 'display_stale': False,
                  'evidence_unavailable': False, 'last_first_interface_root_2xx_at': '2026-01-01T10:00:00+00:00'}
        with patch('dashboard.read_confirmation', return_value=review):
            code, _, page = self.request('POST', '/selection', headers=headers, body='token=' + token + '&domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('В истории есть более ранний ответ 2xx', page)
        self.assertIn('Нельзя считать последующие отказы устойчивой блокировкой', page)

    def test_selection_rechecks_current_queue_and_rejects_ru(self):
        data = {'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only'}]}
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        self.request(path='/selection')
        token = self.server.pending_selection
        self.queue.write_text(json.dumps({'candidates': []}), encoding='utf-8')
        self.assertEqual(self.request('POST', '/selection', headers=headers,
                                      body='token=' + token + '&domain=example.com')[0], 409)
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        self.assertEqual(self.request('POST', '/selection', headers=headers,
                                      body='token=' + token + '&domain=example.ru')[0], 409)

    def test_selection_rejects_cross_origin_without_consuming_nonce(self):
        data = {'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only'}]}
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://attacker.example', 'Content-Type': 'application/x-www-form-urlencoded'}
        self.assertEqual(self.request('POST', '/selection', headers=headers,
                                      body='token=' + token + '&domain=example.com')[0], 403)
        self.assertEqual(self.server.pending_selection, token)

    def test_selection_explains_empty_choice(self):
        data = {'candidates': [{'domain': 'example.com', 'decision': 'manual_review_only'}]}
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers, body='token=' + token)
        self.assertEqual(code, 400)
        self.assertIn('от 1 до 30 доменов', page)

    def test_selection_shows_only_saved_snapshot_overlaps(self):
        data = {'candidates': [{'domain': 'sub.example.com', 'decision': 'manual_review_only'}]}
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        snapshot = Path(self.temp.name) / 'routes.json'
        saved = {'created_at': 'then', 'network_changes': False,
                 'groups': [{'name': 'vpn', 'entries': ['example.com'], 'excluded_entries': [],
                             'routes': [{'interface': 'Wireguard0'}]}]}
        snapshot.write_text(json.dumps(saved), encoding='utf-8')
        self.server.inventory_full_path = snapshot
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&domain=sub.example.com')
        self.assertEqual(code, 200)
        self.assertIn('родительские: example.com', page)
        self.assertIn('Актуальный маршрут и общие IP не проверены', page)
        self.assertIn('vpn: 1 записей; исключений: 0', page)
        self.assertIn('действующие лимиты и свободные места не проверены', page)
        snapshot.unlink()
        self.request(path='/selection')
        token = self.server.pending_selection
        _, _, page = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&domain=sub.example.com')
        self.assertIn('пересечения не проверялись', page)

    def test_selection_estimates_capacity_for_each_group_without_changes(self):
        data = {'candidates': [{'domain': 'sub.example.com', 'decision': 'manual_review_only'}]}
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        snapshot = Path(self.temp.name) / 'routes.json'
        saved = {'created_at': 'then', 'network_changes': False,
                 'groups': [{'name': 'vpn', 'entries': ['example.com'], 'excluded_entries': [],
                             'routes': [{'interface': 'Wireguard0'}]}]}
        snapshot.write_text(json.dumps(saved), encoding='utf-8')
        self.server.inventory_full_path = snapshot
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&domain=sub.example.com&limit=1')
        self.assertEqual(code, 200)
        self.assertIn('vpn: 2 из 1 — по оценке превышают лимит', page)
        self.assertIn('учтено исключений: 0', page)
        self.assertIn('другие сайты также могут совпадать по суффиксу', page)
        self.assertIn('Настройки не изменены', page)
        self.assertEqual(json.loads(snapshot.read_text(encoding='utf-8')), saved)

    def test_selection_bounds_long_overlap_lists(self):
        self.queue.write_text(json.dumps({'candidates': [{'domain': 'example.com',
                                                        'decision': 'manual_review_only'}]}), encoding='utf-8')
        snapshot = Path(self.temp.name) / 'inventory.json'
        saved = {'created_at': 'then', 'network_changes': False,
                 'groups': [{'name': 'vpn', 'entries': ['d%d.example.com' % n for n in range(12)],
                             'excluded_entries': [], 'routes': []}]}
        snapshot.write_text(json.dumps(saved), encoding='utf-8')
        self.server.inventory_full_path = snapshot
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&domain=example.com')
        self.assertEqual(code, 200)
        self.assertIn('и ещё 2', page)

    def test_selection_rejects_bad_capacity_limit(self):
        self.queue.write_text(json.dumps({'candidates': [{'domain': 'example.com',
                                                        'decision': 'manual_review_only'}]}), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, _ = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&domain=example.com&limit=10001')
        self.assertEqual(code, 400)

    def test_passive_dns_can_be_explicitly_previewed_without_route_change(self):
        data = {'candidates': [], 'passive_dns_observations': [
            {'domain': 'unknown.example', 'replies': {'A NXDOMAIN': 1}, 'matched_queries': {'A NXDOMAIN': 1}},
            {'domain': 'service.ru', 'replies': {'A NXDOMAIN': 1}}]}
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        code, _, page = self.request(path='/selection')
        self.assertEqual(code, 200)
        self.assertIn('unknown.example', page)
        self.assertIn('сопоставлено: 1', page)
        self.assertNotIn('service.ru', page)
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&passive=unknown.example&limit=')
        self.assertEqual(code, 200)
        self.assertIn('не подтверждают блокировку', page)
        self.assertIn('unknown.example', page)
        self.assertIn('Данные для ручного сравнения', page)
        self.assertIn('explicit_passive_selection', page)
        self.assertIn('сравнение выполняет реальные сетевые запросы', page)
        self.assertEqual(json.loads(self.queue.read_text(encoding='utf-8')), data)

    def test_passive_selection_rechecks_current_data(self):
        data = {'candidates': [], 'passive_dns_observations': [
            {'domain': 'unknown.example', 'replies': {'A NXDOMAIN': 1}}]}
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        data['passive_dns_observations'] = []
        self.queue.write_text(json.dumps(data), encoding='utf-8')
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, _ = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&passive=unknown.example')
        self.assertEqual(code, 409)

    def test_shared_platform_warning_in_preview(self):
        self.queue.write_text(json.dumps({'candidates': [
            {'domain': 'x.cloudfront.net', 'decision': 'manual_review_only'}]}), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&domain=x.cloudfront.net')
        self.assertEqual(code, 200)
        self.assertIn('IP могут быть общими', page)
        self.assertIn('список предупреждений неполный', page)

    def test_game_service_warning_does_not_assert_login_only(self):
        self.queue.write_text(json.dumps({'candidates': [
            {'domain': 'login.bungie.net', 'decision': 'manual_review_only'}]}), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&domain=login.bungie.net')
        self.assertEqual(code, 200)
        self.assertIn('нельзя гарантировать, что через VPN пойдёт только вход', page)

    def test_selection_displays_historical_recovery_context(self):
        self.queue.write_text(json.dumps({'candidates': [
            {'domain': 'example.com', 'decision': 'manual_review_only',
             'issue_count': 2, 'last_result': 'responded'}]}), encoding='utf-8')
        code, _, page = self.request(path='/selection')
        self.assertEqual(code, 200)
        self.assertIn('проблемных записей: 2', page)
        self.assertIn('последняя запись: Получен ответ', page)
        self.assertIn('Данные исторические, текущее состояние не проверено', page)

    def test_explicit_manual_domain_works_without_observations(self):
        self.queue.write_text(json.dumps({'candidates': []}), encoding='utf-8')
        code, _, page = self.request(path='/selection')
        self.assertEqual(code, 200)
        self.assertIn('Другой домен для ручной проверки', page)
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&manual_domain=last.fm&limit=')
        self.assertEqual(code, 200)
        self.assertIn('Домен введён вручную', page)
        self.assertIn('last.fm', page)
        self.assertIn('explicit_user_entry', page)
        self.assertEqual(json.loads(self.queue.read_text(encoding='utf-8')), {'candidates': []})

    def test_manual_ru_and_internal_names_are_rejected(self):
        self.queue.write_text(json.dumps({'candidates': []}), encoding='utf-8')
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        for name in ('example.ru', 'router.local', '192.168.1.1'):
            self.request(path='/selection')
            token = self.server.pending_selection
            code, _, _ = self.request('POST', '/selection', headers=headers,
                                      body='token=' + token + '&manual_domain=' + name)
            self.assertEqual(code, 400)

    def test_manual_selection_can_verify_saved_before_and_after(self):
        self.queue.write_text(json.dumps({'candidates': []}), encoding='utf-8')
        before_path, after_path = Path(self.temp.name) / 'before.json', Path(self.temp.name) / 'after.json'
        before = {'created_at': '2026-01-01T10:00:00+00:00', 'network_changes': False,
                  'source_commands': ['show sc object-group fqdn', 'show sc dns-proxy route'], 'groups': [
            {'name': 'vpn', 'entries': ['existing.example'], 'excluded_entries': [],
             'routes': [{'interface': 'Wireguard0'}]}]}
        after = json.loads(json.dumps(before))
        after['created_at'] = '2026-01-01T10:01:00+00:00'
        after['groups'][0]['entries'].append('new.example')
        before_path.write_text(json.dumps(before), encoding='utf-8')
        after_path.write_text(json.dumps(after), encoding='utf-8')
        self.server.inventory_before_path = before_path
        self.server.inventory_full_path = after_path
        self.request(path='/selection')
        token = self.server.pending_selection
        headers = {'Origin': 'http://127.0.0.1:' + str(self.server.server_port),
                   'Content-Type': 'application/x-www-form-urlencoded'}
        code, _, page = self.request('POST', '/selection', headers=headers,
                                     body='token=' + token + '&manual_domain=new.example&target_group=vpn')
        self.assertEqual(code, 200)
        self.assertIn('dns_compare.py new.example 9.9.9.9 WAN_IF VPN_IF', page)
        self.assertIn('--dns-result comparison.json', page)
        self.assertIn('confirmation_runner.py new.example WAN_IF VPN_IF', page)
        self.assertIn('--browser-confirm --panel-identity UID GID', page)
        self.assertIn('ожидаемые изменения совпали', page)
        self.assertIn('ожидаемых новых записей: 1', page)
        self.assertIn('Кандидаты на удаление при ручном откате: new.example', page)
        self.assertIn('фактический маршрут и остальные настройки роутера не проверены', page)
        self.assertIn('Снимки могут отличаться от действующего состояния', page)
        self.request(path='/selection')
        token = self.server.pending_selection
        _, _, page = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&manual_domain=new.example&target_group=vpn&operation_result=error')
        self.assertIn('ожидаемое изменение несмотря на ответ об ошибке', page)
        self.assertIn('Повтор команды и автоматический откат не разрешены', page)
        self.request(path='/selection')
        token = self.server.pending_selection
        code, _, _ = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&manual_domain=new.example&operation_result=error')
        self.assertEqual(code, 400)
        after['source_commands'] = ['show rc object-group fqdn', 'show rc dns-proxy route']
        after_path.write_text(json.dumps(after), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        _, _, page = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&manual_domain=new.example&target_group=vpn')
        self.assertIn('источники снимков неизвестны или различаются', page)
        self.assertIn('Кандидаты на удаление не предложены', page)
        after['source_commands'] = before['source_commands']
        after['groups'][0]['entries'].append('unexpected.ru')
        after_path.write_text(json.dumps(after), encoding='utf-8')
        self.request(path='/selection')
        token = self.server.pending_selection
        _, _, page = self.request('POST', '/selection', headers=headers,
                                  body='token=' + token + '&manual_domain=new.example&target_group=vpn')
        self.assertIn('есть отличия от ожидаемых изменений', page)
        self.assertIn('Кандидаты на удаление не предложены', page)
        self.assertIn('unexpected.ru', page)

    def test_before_snapshot_requires_after_snapshot(self):
        with self.assertRaises(ValueError):
            Dashboard(self.queue, inventory_before_path='before.json')

    @unittest.skipUnless(os.name == 'posix', 'POSIX FIFO test')
    def test_fifo_queue_fails_without_blocking_panel(self):
        fifo = Path(self.temp.name) / 'queue-fifo'
        os.mkfifo(fifo)
        self.server.queue_path = fifo
        self.assertEqual(self.request()[0], 503)
        self.server.queue_path = self.queue
        self.assertEqual(self.request()[0], 200)

    def test_duplicate_host_headers_are_rejected(self):
        port = self.server.server_port
        token = base64.b64encode(("viewer:" + self.server.password).encode("ascii")).decode("ascii")
        request = ("GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nHost: evil.example\r\n"
                   "Authorization: Basic %s\r\nConnection: close\r\n\r\n" % (port, token)).encode("ascii")
        with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
            connection.sendall(request)
            chunks = []
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            response = b"".join(chunks)
        self.assertIn(b" 400 ", response.split(b"\r\n", 1)[0])

    def test_authentication_is_required_and_no_private_data_leaks(self):
        for auth in ("", "Basic not-base64!", "Basic dmlld2VyOndyb25n"):
            with self.subTest(auth=auth):
                code, headers, page = self.request(headers={"Authorization": auth})
                self.assertEqual(code, 401)
                self.assertIn("WWW-Authenticate", dict(headers))
                self.assertNotIn("first.example", page)

    def test_missing_queue_does_not_expose_path(self):
        self.queue.unlink()
        code, _, page = self.request()
        self.assertEqual(code, 503)
        self.assertNotIn(str(self.queue), page)

    def test_log_tail_is_bounded(self):
        self.log.write_text("".join("line-%d\n" % i for i in range(45)), encoding="utf-8")
        lines = read_recent_events(self.log)
        self.assertEqual(len(lines), 30)
        self.assertEqual(lines[0], "line-15")
        self.assertEqual(lines[-1], "line-44")

    def test_missing_log_does_not_expose_path(self):
        self.log.unlink()
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn("Журнал недоступен", page)
        self.assertNotIn(str(self.log), page)

    def test_optional_status_is_visible_and_escaped(self):
        self.server.observer_pid = 123
        with patch("dashboard.inspect_observer", return_value="Найден <observer>"):
            code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn("Найден &lt;observer&gt;", page)
        self.assertNotIn("Найден <observer>", page)

    def test_lifecycle_identity_is_checked_and_time_shown(self):
        identity = {"boot_id": "11111111-1111-1111-1111-111111111111", "start_ticks": 1234}
        event = {"pid": 4321, "identity": identity}
        self.log.write_text("2026-11-30 12:00:00 heartbeat - " + json.dumps(event) + "\n", encoding="utf-8")
        with patch("dashboard.inspect_observer", return_value="Идентификатор совпал; активность не подтверждена") as inspect:
            code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn("Последняя служебная запись: 2026-11-30 12:00:00", page)
        self.assertIn("активность не подтверждена", page)
        inspect.assert_called_once_with(4321, expected_identity=identity)

    def test_stopped_log_does_not_assert_current_process_state(self):
        self.log.write_text('2026-11-30 12:01:00 stopped - {"pid":123,"identity":null}\n', encoding="utf-8")
        with patch("dashboard.inspect_observer") as inspect:
            code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn("текущее состояние не подтверждено", page)
        inspect.assert_not_called()

    def test_queue_can_be_derived_from_log_on_refresh(self):
        self.server.queue_from_log = True
        line = "2026-11-30 12:00:00 result sample.example tcp_timeout\n"
        ru = "2026-11-30 12:00:00 result service.ru tcp_timeout\n"
        self.queue.write_text(line + ru + ru, encoding="utf-8")
        self.assertNotIn("sample.example", self.request()[2])
        with self.queue.open("a", encoding="utf-8") as source:
            source.write(line)
        page = self.request()[2]
        self.assertIn("sample.example", page)
        self.assertNotIn("service.ru", page)

    def test_oversized_queue_is_not_read(self):
        self.queue.write_bytes(b" " * (5 * 1024 * 1024 + 1))
        self.assertEqual(self.request()[0], 503)

    def test_large_log_uses_tail_and_marks_partial_history(self):
        self.server.queue_from_log = True
        line = b"2026-11-30 12:00:00 result tail.example tcp_timeout\n"
        self.queue.write_bytes(b"x" * (5 * 1024 * 1024) + b"\n" + line * 2)
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn("tail.example", page)
        self.assertIn("История ограничена концом журнала", page)

    def test_search_filters_domains_and_recent_log(self):
        self.write_queue(["first.example", "second.example"])
        self.log.write_text("first.example error\nsecond.example error\n", encoding="utf-8")
        code, headers, page = self.request(path="/?q=FIRST")
        self.assertEqual(code, 200)
        self.assertIn("first.example", page)
        self.assertNotIn("second.example", page)
        self.assertIn("value=\"FIRST\"", page)
        self.assertIn("form-action 'self'", dict(headers)["Content-Security-Policy"])

    def test_search_rejects_bad_parameters_and_escapes_value(self):
        for path in ("/?q=one&q=two", "/?other=value", "/?q=%0a", "/?q=" + "a" * 101):
            with self.subTest(path=path):
                self.assertEqual(self.request(path=path)[0], 400)
        code, _, page = self.request(path="/?q=%3Cscript%3E")
        self.assertEqual(code, 200)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)

    def test_comparisons_are_attached_without_network_actions(self):
        directory = Path(self.temp.name) / "comparisons"
        directory.mkdir(mode=0o700)
        for domain in ("first.example", "other.example", "service.ru"):
            name = "comparison-" + hashlib.sha256(domain.encode("ascii")).hexdigest()[:16] + ".json"
            item = {"domain": domain, "automatic_route_change": False,
                    "review_hint": "repeated_difference_review_manually", "egress_distinct": True,
                    "observations": [{"interface": "wan", "attempts": [{"http_status": 403}]},
                                     {"interface": "vpn", "attempts": [{"http_status": 200}]}]}
            write_private_new(directory / name, json.dumps(item))
        self.server.comparison_dir = directory
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn("прикреплено 1, нет в очереди 1, исключено 1", page)
        self.assertIn("wan: 403", page)
        self.assertIn("vpn: 200", page)
        self.assertNotIn("service.ru", page)

    def test_comparison_directory_error_does_not_hide_queue_or_path(self):
        self.server.comparison_dir = Path(self.temp.name) / "missing"
        code, _, page = self.request()
        self.assertEqual(code, 200)
        self.assertIn("Не удалось прочитать сравнения", page)
        self.assertIn("first.example", page)
        self.assertNotIn(str(self.server.comparison_dir), page)

    def test_empty_query_does_not_depend_on_parser_version(self):
        with patch("dashboard.parse_qsl", side_effect=AssertionError("should not parse empty query")):
            code, _, page = self.request(path="/")
        self.assertEqual(code, 200)
        self.assertIn("first.example", page)


if __name__ == "__main__":
    unittest.main()
