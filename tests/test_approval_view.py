import base64
import http.client
import json
import re
import subprocess
import threading
import unittest
from unittest.mock import patch

from approval_view import Panel
from confirm_change import ask, review
from manual_apply import prepare, proposal


class PanelTests(unittest.TestCase):
    def test_real_change_shows_action_and_whole_config_warning(self):
        from approval_view import parse_view
        view = dict(kind='change', domain='site.example', interface='wg', group='vpn', rows_used=12,
                    revision='b' * 64, later_edits=False)
        for action, basis, title, count in (('add', 'manual', 'Добавить', 13),
                                            ('remove', 'cleanup', 'Исключить', 11),
                                            ('restore', 'receipt', 'Вернуть', 13)):
            view.update(operation=action, basis=basis, later_edits=action == 'restore')
            self.server.view = parse_view(json.dumps(view).encode())
            status, page = self.request()
            self.assertEqual(status, 200)
            for label in (title + ' домен на роутере?', 'всю текущую конфигурацию', 'site.example',
                          f'12 → {count}', view['revision']):
                self.assertIn(label, page)
            self.assertEqual('более поздние изменения' in page, action == 'restore')
        for change in (dict(operation='edit'), dict(rows_used=300), dict(basis='cleanup'), dict(group='x<script>')):
            with self.assertRaises(ValueError):
                parse_view(json.dumps(dict(view, **change)).encode())

    def test_queue_consent_shows_only_fixed_summary(self):
        from approval_view import parse_view
        view = dict(kind='queue', groups=['a<b', 'next'], first='wan', second='vpn',
                    batches=2, rows=42, digest='a' * 64)
        self.server.view = parse_view(json.dumps(view).encode())
        status, page = self.request()
        self.assertEqual(status, 200)
        for label in ('a&lt;b', 'next', '126', view['digest'], 'STOP', 'Проверить сейчас'):
            self.assertIn(label, page)
        self.server.view = parse_view(json.dumps(dict(view, reused=100)).encode())
        page = self.request()[1]
        self.assertIn('Продолжить проверку?', page)
        self.assertIn('Осталось не более</dt><dd>26', page)
        self.server.view = parse_view(json.dumps(dict(view, reused=60, restart=2)).encode())
        self.assertIn('Часть 2 проверим с начала', self.request()[1])
        self.server.view = parse_view(json.dumps(dict(view, save_rounds=True)).encode())
        self.assertIn('после каждого раунда', self.request()[1])
        for change in (dict(rows=61), dict(groups=['x', 'x']), dict(digest='<script>'), dict(path='x'),
                       dict(restart=1), dict(reused=0, restart=True), dict(reused=0, restart=3),
                       dict(save_rounds=1),
                       dict(reused=127), dict(reused=True)):
            with self.assertRaises(ValueError):
                parse_view(json.dumps(dict(view, **change)).encode())

    def test_dns_confirmation_is_fixed(self):
        from approval_view import parse_view
        view = dict(kind='dns', domain='site.example', resolver='9.9.9.9', first='wan', second='vpn',
                    record='A', secure=True, repeat=True)
        self.server.view = parse_view(json.dumps(view).encode())
        status, page = self.request()
        self.assertEqual(status, 200)
        for word in ('site.example','9.9.9.9','12</dd>','пять минут','сертификата','не откроет сайт'):
            self.assertIn(word, page)
        for change in (dict(domain='<script>'),dict(first='vpn'),dict(record='MX'),dict(secure=1),
                       dict(repeat='yes'),dict(path='secret')):
            with self.assertRaises(ValueError):
                parse_view(json.dumps(dict(view,**change)).encode())

    def test_domain_view_accepts_only_preselected_values(self):
        from approval_view import parse_view
        view = dict(kind='domain', domain='site.example', control='check.example', first='wan', second='vpn')
        self.server.view = parse_view(json.dumps(view).encode())
        status, page = self.request()
        self.assertEqual(status, 200)
        for label in ('site.example', 'check.example', 'api.ipify.org', 'Проверить сейчас'):
            self.assertIn(label, page)
        for change in (dict(extra='x'), dict(second='wan'), dict(control='site.example'), dict(first='\n')):
            with self.assertRaises(ValueError):
                parse_view(json.dumps(dict(view, **change)).encode())

    def setUp(self):
        self.now = 0
        self.view = dict(domain='new.example', group='<vpn>', interface='WG', rows_used=299, simulation=True)
        self.server = Panel(self.view, clock=lambda: self.now)
        self.addCleanup(self.server.server_close)
        self.auth = 'Basic ' + base64.b64encode(('viewer:' + self.server.password).encode()).decode()
        self.headers = {'Authorization': self.auth, 'Origin': 'http://' + self.server.host,
                        'Content-Type': 'application/x-www-form-urlencoded'}
        self.body = 'token=' + self.server.token + '&choice=confirm'

    def request(self, method='GET', body=None, **headers):
        server = self.server
        server.timeout = 3
        thread = threading.Thread(target=server.handle_request)
        thread.start()
        connection = http.client.HTTPConnection(server.host, timeout=3)
        try:
            connection.request(method, '/', body, {**self.headers, **headers})
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()
            thread.join(4)
            self.assertFalse(thread.is_alive())

    def test_single_use_and_cancel(self):
        status, page = self.request()
        self.assertEqual(status, 200)
        self.assertIn('&lt;vpn&gt;', page)
        self.assertIn('299 → 300', page)
        self.assertIn(self.server.token, page)
        self.assertNotIn(self.server.password, page)
        self.assertEqual(self.request('POST', self.body.replace('confirm', 'cancel'))[0], 200)
        self.assertEqual(self.server.wait(), 'cancel')
        self.assertEqual(self.request('POST', self.body)[0], 409)
        self.assertEqual(self.server.decision, 'cancel')

    def test_reject_foreign_requests_and_modified_fields(self):
        self.assertEqual(self.request(Authorization='')[0], 401)
        self.assertEqual(self.request(Host='example.org')[0], 400)
        self.assertEqual(self.request('POST', self.body, Origin='null')[0], 403)
        for body in (self.body + '&domain=other.example', self.body + '&choice=cancel',
                     self.body.replace(self.server.token, 'wrong'), 'choice=confirm'):
            self.assertEqual(self.request('POST', body)[0], 403)
        self.assertIsNone(self.server.decision)
        self.assertEqual(self.request('POST', self.body)[0], 200)
        self.assertEqual(self.server.wait(), 'confirm')

    def test_expired(self):
        self.now = 120
        self.assertEqual(self.request('POST', self.body)[0], 409)
        self.assertEqual(self.server.wait(), 'expired')


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = {'network_changes': False, 'groups': [
            {'name': 'vpn', 'entries': [], 'excluded_entries': [], 'routes': [{'interface': 'WG'}]}]}
        self.plan = prepare(self.snapshot, 'vpn', 'WG', 'new.example')
        self.data = proposal(self.plan)

    def test_stale_and_cancel(self):
        with patch('confirm_change.ask', return_value='cancel') as prompt, patch('confirm_change.rehearse') as run:
            with self.assertRaises(ValueError):
                review(self.snapshot, dict(self.data, revision='stale'))
            prompt.assert_not_called()
            self.assertFalse(review(self.snapshot, self.data)['simulated'])
            run.assert_not_called()

    def test_only_exact_success_in_time(self):
        with patch('confirm_change.subprocess.Popen') as popen:
            child = popen.return_value.__enter__.return_value
            child.returncode = 0
            child.communicate.return_value = (b'confirm\r\n', None)
            self.assertTrue(review(self.snapshot, self.data)['simulated'])
            self.assertEqual(ask(self.plan, clock=iter([0, 0, 120]).__next__), 'expired')
            for code, output in [(1, b'confirm\n'), (0, b'confirm\nconfirm\n'), (0, b'')]:
                child.returncode = code
                child.communicate.return_value = (output, None)
                with self.assertRaises(ValueError):
                    ask(self.plan)
            child.communicate.side_effect = [subprocess.TimeoutExpired('panel', 120), (b'', None)]
            self.assertEqual(ask(self.plan), 'expired')
            child.kill.assert_called_once()

    def test_real_child_and_cli(self):
        from pathlib import Path
        import sys
        import tempfile
        from urllib.parse import urlsplit
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as work:
            snapshot = Path(work) / 'snapshot.json'
            proposal_file = Path(work) / 'proposal.json'
            snapshot.write_text(json.dumps(self.snapshot))
            proposal_file.write_text(json.dumps(self.data))
            cmd = [sys.executable, '-X', 'utf8', str(Path(__file__).resolve().parents[1] / 'confirm_change.py'),
                   '--snapshot', str(snapshot), '--proposal', str(proposal_file)]
            with ThreadPoolExecutor(1) as pool, subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=work) as parent:
                try:
                    line = pool.submit(parent.stderr.readline).result(timeout=10).decode()
                    url, _, password = line.strip().partition('  Login: viewer  Password: ')
                    host = urlsplit(url).netloc
                    self.assertRegex(host, r'^127\.0\.0\.1:[0-9]+$')
                    auth = 'Basic ' + base64.b64encode(('viewer:' + password).encode()).decode()
                    client = http.client.HTTPConnection(host, timeout=5)
                    try:
                        client.request('GET', '/', headers={'Authorization': auth})
                        page = client.getresponse().read().decode()
                        token = re.search('name="token" value="([^"]+)"', page).group(1)
                        self.assertIn('new.example', page)
                        client.request('POST', '/', 'token=' + token + '&choice=confirm',
                                       {'Authorization': auth, 'Origin': 'http://' + host,
                                        'Content-Type': 'application/x-www-form-urlencoded'})
                        self.assertEqual(client.getresponse().status, 200)
                    finally:
                        client.close()
                    output, err = parent.communicate(timeout=10)
                    self.assertEqual(parent.returncode, 0)
                    self.assertEqual(err, b'')
                    result = json.loads(output)
                    self.assertTrue(result['simulated'])
                    self.assertFalse(result['network_changes'])
                    self.assertEqual(result['restored_rows'], 0)
                    self.assertNotIn(password.encode(), output)
                finally:
                    if parent.poll() is None:
                        parent.kill()


class BatchViewTests(unittest.TestCase):
    def test_active_batch_has_explicit_warning_and_only_two_choices(self):
        from approval_view import parse_view
        view = dict(kind='batch', group='vpn', selected=['one.example', 'two.example'],
                    first='wan', second='vpn', seconds=900)
        for invalid in (dict(view, selected=[]), dict(view, seconds=True), dict(view, command='anything')):
            with self.assertRaises(ValueError):
                parse_view(json.dumps(invalid).encode())
        with Panel(parse_view(json.dumps(view).encode())) as server:
            server.timeout = 3
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            connection = http.client.HTTPConnection(server.host, timeout=3)
            try:
                auth = 'Basic ' + base64.b64encode(('viewer:' + server.password).encode()).decode()
                connection.request('GET', '/', headers={'Authorization': auth})
                page = connection.getresponse().read().decode()
                self.assertIn('реальные сетевые запросы', page)
                self.assertIn('one.example', page)
                self.assertIn('two.example', page)
                self.assertEqual(page.count('<button'), 2)
                self.assertNotIn('name="domain"', page)
            finally:
                connection.close()
                thread.join(4)


class IsolatedPanelTests(unittest.TestCase):
    def status(self):
        return dict(process_check_complete=True, account_check_complete=True,
                    uid_active=False, gid_active=False, uid_in_account_files=False,
                    gid_in_group_files=False, gid_in_passwd_primary=False)

    def test_conflicts_or_missing_checks_refuse_child(self):
        from confirm_change import panel_options
        for key in self.status():
            status = self.status()
            status[key] = not status[key]
            with self.subTest(key=key), patch('trial_preflight.id_conflicts', return_value=status):
                with self.assertRaises(ValueError):
                    panel_options(12345, 12345)

    def test_isolated_launch_only_sends_selected_names_on_stdin(self):
        from confirm_change import prompt
        view = dict(kind='batch', group='private-group', selected=['private-domain.example'],
                    first='wan', second='vpn', seconds=900)
        with patch('trial_preflight.id_conflicts', return_value=self.status()), patch('subprocess.Popen') as popen:
            process = popen.return_value.__enter__.return_value
            process.returncode = 0
            process.communicate.return_value = (b'cancel\n', None)
            self.assertEqual(prompt(view, identity=(12345, 12346)), 'cancel')
            cmd = popen.call_args.args[0]
            options = popen.call_args.kwargs
            self.assertEqual((options['user'], options['group']), (12345, 12346))
            self.assertEqual(options['extra_groups'], ())
            self.assertEqual(options['cwd'], '/')
            self.assertEqual(options['env'], {'LC_ALL': 'C'})
            self.assertTrue(options['close_fds'])
            self.assertEqual(json.loads(process.communicate.call_args.args[0]), view)
            self.assertNotIn('private-domain.example', ' '.join(cmd))
            self.assertIn('-I', cmd)
            self.assertIn('-S', cmd)
            self.assertIn('-B', cmd)
            self.assertNotIn('shell', options)

    def test_invalid_identity_never_falls_back_to_privileged_launch(self):
        from confirm_change import prompt
        with patch('subprocess.Popen') as start:
            for ids in ((0, 1000), (1000, 0), (65534, 65534), (-1, 2000)):
                with self.assertRaises(ValueError):
                    prompt({}, identity=ids)
            start.assert_not_called()
