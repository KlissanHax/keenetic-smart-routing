"""Verify session startup and loss of an IPv4 address in a disposable Linux network namespace."""
from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_session import AuditSession
from binding_helper import request_bound_socket
from demo_dashboard import demo_files


def operator():
    if os.geteuid() == 0:
        raise RuntimeError('the session must run as an ordinary user')
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        inventory, _ = demo_files(root, datetime.now(timezone.utc))
        session = AuditSession(inventory, root, ['demo-1'], 'trial-wan', 'trial-vpn')
        session.arm(session.digest)
        print('ready', flush=True)
        if input() != 'continue':
            raise RuntimeError('unexpected trial command')
        if not session.request('run', 0) or session.tick() or session.view()[0] != 'binding_lost':
            raise RuntimeError('loss of the second interface address did not stop the job')
        if list(root.glob('audit-*')) or (root / 'queue-status.json').exists():
            raise RuntimeError('a list check started after an interface lost its address')
        session.close()


def setup():
    # CI creates a new network namespace before invoking this script.
    if os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino:
        raise RuntimeError('requires an isolated network namespace')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    if min(uid, gid) <= 0:
        raise RuntimeError('requires an ordinary user to run the scanner')
    for interface, address in [('trial-wan', '192.0.2.1/32'), ('trial-vpn', '198.51.100.1/32')]:
        subprocess.run(['ip', 'link', 'add', interface, 'type', 'dummy'], check=True)
        subprocess.run(['ip', 'address', 'add', address, 'dev', interface], check=True)
        subprocess.run(['ip', 'link', 'set', interface, 'up'], check=True)
    test_helper(uid, gid)
    with subprocess.Popen([sys.executable, '-B', '-m', 'tests.linux_session_trial', 'operator'],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                          user=uid, group=gid, extra_groups=[]) as child:
        try:
            if child.stdout.readline().strip() != 'ready':
                raise RuntimeError('unprivileged session failed to arm')
            subprocess.run(['ip', 'address', 'del', '198.51.100.1/32', 'dev', 'trial-vpn'], check=True)
            child.communicate('continue\n', timeout=15)
            if child.returncode:
                raise RuntimeError('session did not handle address loss')
        finally:
            if child.poll() is None:
                child.kill()


def helper_operator(path):
    if os.geteuid() == 0:
        raise RuntimeError('the helper client must be an ordinary user')
    try:
        request_bound_socket(path, 'lo').close()
    except PermissionError:
        pass
    else:
        raise RuntimeError('the helper served an interface outside the allowlist')
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        inventory, _ = demo_files(root, datetime.now(timezone.utc))
        session = AuditSession(inventory, root, ['demo-1'], 'trial-wan', 'trial-vpn', binding_socket=path)
        session.arm(session.digest)
        session.close()


def test_helper(uid, gid):
    command = [sys.executable, '-B', 'binding_helper.py', str(uid), 'trial-wan', 'trial-vpn',
               '--seconds', '20', '--maximum', '2']
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as helper:
        try:
            socket_path = helper.stdout.readline().strip()
            if not socket_path:
                raise RuntimeError('the binding helper did not start')
            subprocess.run([sys.executable, '-B', '-m', 'tests.linux_session_trial', 'helper', socket_path],
                           user=uid, group=gid, extra_groups=[], timeout=10, check=True)
            if helper.wait(timeout=5) or Path(socket_path).parent.exists():
                raise RuntimeError('the helper did not remove its temporary directory')
        finally:
            if helper.poll() is None:
                helper.terminate()


if __name__ == '__main__':
    if sys.argv[1:] == ['operator']:
        operator()
    elif len(sys.argv) == 3 and sys.argv[1] == 'helper':
        helper_operator(Path(sys.argv[2]))
    else:
        setup()
