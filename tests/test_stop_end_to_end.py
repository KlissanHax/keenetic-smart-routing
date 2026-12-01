import base64
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from dashboard import Dashboard


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'geteuid') and os.geteuid() != 0 and Path('/proc').is_dir(),
                     'requires unprivileged Linux /proc')
class CooperativeStopIntegrationTests(unittest.TestCase):
    def test_control_stops_only_its_synthetic_child(self):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            control = root / 'control'
            control.mkdir(mode=0o700)
            log = root / 'observer.log'
            child_path = root / 'observer.py'
            child_path.write_text('''
import json, os, sys, time
from process_identity import read_identity
from stop_control import open_control_dir, consume_stop
control, log = sys.argv[1:]
token = 'd' * 32
event = {'pid': os.getpid(), 'identity': read_identity(os.getpid()), 'control_token': token}
fd = open_control_dir(control)
with open(log, 'w', encoding='utf-8') as out:
    out.write('2026-12-01 12:00:00 started - ' + json.dumps(event) + '\\n')
    out.flush()
    end = time.monotonic() + 15
    while time.monotonic() < end:
        if consume_stop(fd, token):
            out.write('2026-12-01 12:00:01 stopped - ' + json.dumps(dict(event, reason='control')) + '\\n')
            out.flush()
            os.close(fd)
            sys.exit(0)
        time.sleep(0.05)
os.close(fd)
sys.exit(2)
''', encoding='utf-8')
            env = dict(os.environ, PYTHONPATH=str(source))
            child = subprocess.Popen([sys.executable, '-B', str(child_path), str(control), str(log)], env=env)
            server = None
            thread = None
            try:
                deadline = time.monotonic() + 8
                while not log.exists() or not log.stat().st_size:
                    if time.monotonic() >= deadline or child.poll() is not None:
                        self.fail('synthetic observer did not start')
                    time.sleep(0.05)
                server = Dashboard(root / 'missing-queue.json', log_path=log, control_dir=control)
                thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
                thread.start()
                token = base64.b64encode(('viewer:' + server.password).encode('ascii')).decode('ascii')
                headers = {'Authorization': 'Basic ' + token}
                client = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=4)
                client.request('GET', '/control', headers=headers)
                response = client.getresponse()
                page = response.read().decode('utf-8')
                self.assertEqual(response.status, 200)
                nonce = re.search(r'name="token" value="([A-Za-z0-9_-]+)"', page)
                self.assertIsNotNone(nonce, page)
                client.close()
                client = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=4)
                headers.update({'Origin': 'http://127.0.0.1:' + str(server.server_port),
                                'Content-Type': 'application/x-www-form-urlencoded'})
                client.request('POST', '/stop', body='token=' + nonce.group(1), headers=headers)
                response = client.getresponse()
                response.read()
                self.assertEqual(response.status, 200)
                client.close()
                self.assertEqual(child.wait(timeout=5), 0)
                self.assertIn('"reason": "control"', log.read_text(encoding='utf-8'))
                client = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=4)
                client.request('GET', '/stop-status', headers={'Authorization': 'Basic ' + token})
                response = client.getresponse()
                self.assertIn('Остановка подтверждена', response.read().decode('utf-8'))
                client.close()
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                if server is not None:
                    server.shutdown()
                    server.server_close()
                if thread is not None:
                    thread.join(timeout=3)
