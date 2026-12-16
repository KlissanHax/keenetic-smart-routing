"""Compare running and boot configuration locally. Never export either configuration."""
import hashlib
import json
import os
import re
import selectors
import subprocess
import time


LIMIT = 2 * 1024 * 1024
HEADERS = (b'! $$$ Agent:', b'! $$$ Last change:', b'! $$$ Md5 checksum:')


class ConfigurationUnavailable(ValueError):
    pass


class PendingChanges(ValueError):
    pass


def _read(boot):
    """Only fixed commands. Bound memory and time even for a stalled CLI."""
    command = 'more startup-config' if boot else 'show running-config'
    deadline = time.monotonic() + 15
    with subprocess.Popen(['/bin/ndmc', '-c', command], stdout=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        try:
            data = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0 or not selector.select(left):
                        raise ConfigurationUnavailable()
                    chunk = os.read(process.stdout.fileno(), 16384)
                    if not chunk:
                        break
                    if len(data) + len(chunk) > LIMIT:
                        raise ConfigurationUnavailable()
                    data.extend(chunk)
            if process.wait(timeout=max(0, deadline - time.monotonic())):
                raise ConfigurationUnavailable()
            return bytes(data)
        finally:
            if process.poll() is None:
                process.kill()


def _signature(raw, target=None):
    # Ignore only generated metadata. Keep order, spacing and every other line.
    if not raw or len(raw) > LIMIT:
        raise ConfigurationUnavailable()
    lines = raw.replace(b'\x1b[K', b'').replace(b'\r\n', b'\n').split(b'\n')
    if (len(lines) < 7 or lines[-2:] != [b'!', b'']
            or any(not line.startswith(key) for line, key in zip(lines, HEADERS))
            or any(b'\x00' in line or b'\r' in line or b'\x1b' in line for line in lines)):
        raise ConfigurationUnavailable()
    digest = hashlib.sha256()
    group = entry = None
    if target:
        group = b'object-group fqdn ' + target[0].encode('ascii')
        entry = b'    include ' + target[1].encode('ascii')
    inside = False
    groups = matches = 0
    for line in lines[3:]:
        if not line.startswith(b' '):
            inside = line == group
            groups += int(inside)
        if inside and line == entry:
            matches += 1
            continue
        digest.update(line)
        digest.update(b'\n')
    if target and (groups != 1 or matches > 1):
        raise ConfigurationUnavailable()
    return digest.digest(), bool(matches)


def _sample(boot, target):
    try:
        return _signature(_read(boot), target)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ConfigurationUnavailable() from None


def compare():
    """Only disclose the verdict. Equal output is not proof of persistence after reboot."""
    try:
        live = _sample(False, None)
        saved = _sample(True, None)
        if live != _sample(False, None) or saved != _sample(True, None):
            return 'unstable'
        return 'match' if live == saved else 'different'
    except ConfigurationUnavailable:
        return 'unavailable'


class SaveGuard:
    def __init__(self, change):
        match = re.fullmatch(r'object-group fqdn ([A-Za-z0-9_.-]+) (no )?include ([a-z0-9.-]+)', change)
        if not match:
            raise ConfigurationUnavailable()
        self.target = match[1], match[3]
        self.present = bool(match[2])
        self.baseline, present = _sample(True, self.target)
        if present != self.present or not self.matches(False, False):
            raise PendingChanges()

    def matches(self, live_changed, boot_changed):
        return (_sample(True, self.target) == (self.baseline, self.present != boot_changed)
                and _sample(False, self.target) == (self.baseline, self.present != live_changed))


if __name__ == '__main__':
    result = compare()
    print(json.dumps(dict(configuration=result, network_changes=False)))
    raise SystemExit(0 if result == 'match' else 1)
