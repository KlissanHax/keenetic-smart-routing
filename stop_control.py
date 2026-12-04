"""Private, instance-specific cooperative stop requests; no signals or routes."""
import os
from pathlib import Path
import re
import secrets
import stat

from process_identity import read_identity

TOKEN = re.compile(r'^[0-9a-f]{32}$')
MESSAGE = b'stop\n'


def eligible_instance(lifecycle, proc_root=Path('/proc')):
    """Check the recorded instance still matches a local non-root observer."""
    if not isinstance(lifecycle, dict) or lifecycle.get('stage') not in ('started', 'heartbeat'):
        return False
    pid, identity, token = lifecycle.get('pid'), lifecycle.get('identity'), lifecycle.get('control_token')
    if (not isinstance(pid, int) or isinstance(pid, bool) or not 1 <= pid <= 4194304
            or not isinstance(identity, dict) or set(identity) != {'boot_id', 'start_ticks'}
            or not isinstance(identity['boot_id'], str) or not re.fullmatch(r'[0-9a-f-]{32,64}', identity['boot_id'])
            or not isinstance(identity['start_ticks'], int) or isinstance(identity['start_ticks'], bool) or identity['start_ticks'] < 0
            or not isinstance(token, str) or not TOKEN.fullmatch(token)
            or not hasattr(os, 'geteuid') or os.geteuid() == 0):
        return False
    root = Path(proc_root)
    try:
        if read_identity(pid, root) != identity:
            return False
        with (root / str(pid) / 'cmdline').open('rb') as source:
            raw = source.read(16385)
        if len(raw) > 16384 or not any(Path(arg.decode('utf-8', 'replace')).name == 'observer.py'
                                       for arg in raw.split(b'\0') if arg):
            return False
        with (root / str(pid) / 'status').open('rb') as source:
            status = source.read(65537)
        if len(status) > 65536:
            return False
        match = re.search(rb'^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$', status, re.MULTILINE)
        return bool(match and all(int(value) == os.geteuid() for value in match.groups()))
    except (OSError, ValueError):
        return False


def instance_ended(pid, identity, proc_root=Path('/proc')):
    """Return True only when the recorded process is gone or a zombie."""
    if (not isinstance(pid, int) or isinstance(pid, bool) or not 1 <= pid <= 4194304
            or not isinstance(identity, dict) or set(identity) != {'boot_id', 'start_ticks'}
            or not isinstance(identity['boot_id'], str) or not re.fullmatch(r'[0-9a-f-]{32,64}', identity['boot_id'])
            or not isinstance(identity['start_ticks'], int)
            or isinstance(identity['start_ticks'], bool) or identity['start_ticks'] < 0):
        return None
    root = Path(proc_root)
    if not root.is_dir():
        return None
    try:
        with (root / str(pid) / 'stat').open('rb') as source:
            data = source.read(4097)
        if len(data) > 4096 or b')' not in data:
            return None
        suffix = data.rsplit(b')', 1)[1].strip().split(None, 1)
        if not suffix:
            return None
        if suffix[0] == b'Z':
            return True
        current = read_identity(pid, root)
        if current is None:
            return None
        return current != identity
    except FileNotFoundError:
        # A hidden or inaccessible /proc entry is not sufficient proof that
        # the process exited. Signal 0 checks existence without sending a
        # terminating signal; only ESRCH confirms the PID is absent.
        if root != Path('/proc') or not hasattr(os, 'kill'):
            return None
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            return None
        return None
    except (OSError, ValueError):
        return None


def open_control_dir(path):
    if (os.name != 'posix' or not hasattr(os, 'geteuid') or os.open not in os.supports_dir_fd
            or os.link not in os.supports_dir_fd or os.unlink not in os.supports_dir_fd
            or os.stat not in os.supports_dir_fd or os.link not in os.supports_follow_symlinks):
        raise ValueError('secure control directory is unavailable')
    if not hasattr(os, 'O_NOFOLLOW') or not hasattr(os, 'O_DIRECTORY'):
        raise ValueError('secure directory flags are unavailable')
    path = Path(path)
    if path.is_symlink():
        raise ValueError('control directory cannot be a symlink')
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError('control directory must be private and owned by this user')
        return fd
    except Exception:
        os.close(fd)
        raise


def request_stop(dirfd, token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise ValueError('invalid stop token')
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    temp = 'pending-' + secrets.token_hex(16)
    fd = os.open(temp, flags, 0o600, dir_fd=dirfd)
    try:
        with os.fdopen(fd, 'wb') as target:
            target.write(MESSAGE)
        # Publish only a complete file, atomically and without replacing an
        # existing request. The observer never sees the temporary name.
        os.link(temp, 'stop-' + token, src_dir_fd=dirfd, dst_dir_fd=dirfd, follow_symlinks=False)
    finally:
        os.unlink(temp, dir_fd=dirfd)


def consume_stop(dirfd, token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise ValueError('invalid stop token')
    name = 'stop-' + token
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077 or source.read(16) != MESSAGE):
            raise ValueError('invalid stop request')
        current = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('stop request changed while reading')
        os.unlink(name, dir_fd=dirfd)
    return True
