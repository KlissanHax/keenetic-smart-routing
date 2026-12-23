"""Calendar and single-run decisions only. Does not install a scheduler."""
import argparse
import calendar
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile

UTC = timezone.utc


def instant(value):
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError('an aware timestamp is required')
    return value.astimezone(UTC)


def resolve_zone(name):
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_+/-]{1,80}', name):
        raise ValueError('invalid timezone')
    if name == 'UTC':
        return UTC
    try:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    except ImportError as exc:
        raise ValueError('only UTC is available without zoneinfo') from exc
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError as exc:
        raise ValueError('timezone unavailable') from exc


@dataclass(frozen=True)
class Schedule:
    frequency: str = 'off'
    at: str = '03:00'
    zone: str = 'UTC'
    day: int = None

    def __post_init__(self):
        if self.frequency not in ('off', 'daily', 'weekly', 'monthly'):
            raise ValueError('invalid frequency')
        if not isinstance(self.at, str) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', self.at):
            raise ValueError('expected HH:MM')
        limit = {'weekly': 7, 'monthly': 31}.get(self.frequency)
        if limit is None:
            if self.day is not None:
                raise ValueError('unexpected day')
        elif type(self.day) is not int or not 1 <= self.day <= limit:
            raise ValueError('expected ISO weekday or day of month')
        resolve_zone(self.zone)

    def next_after(self, moment):
        """Return the next local time. Skip gaps and use the first fold once."""
        after = instant(moment)
        if self.frequency == 'off':
            return None
        zone = resolve_zone(self.zone)
        date = after.astimezone(zone).date()
        hour, minute = map(int, self.at.split(':'))
        for offset in range(100):
            current = date + timedelta(days=offset)
            if self.frequency == 'weekly' and current.isoweekday() != self.day:
                continue
            if self.frequency == 'monthly':
                last = calendar.monthrange(current.year, current.month)[1]
                if current.day != min(last, self.day):
                    continue
            local = datetime(current.year, current.month, current.day, hour, minute, tzinfo=zone)
            utc = instant(local)
            if utc > after and utc.astimezone(zone) == local:
                return local
        raise ValueError('no valid time in search window')

    def decide(self, now, *, busy, manual=False, last_slot=None):
        """A tick can consume only its own minute. Caller must lock and persist consumed slots."""
        if type(busy) is not bool or type(manual) is not bool:
            raise ValueError('expected boolean run state')
        now = instant(now)
        minute = now.replace(second=0, microsecond=0)
        prior = instant(last_slot) if last_slot is not None else None
        slot = self.next_after(minute - timedelta(seconds=1))
        due = slot is not None and instant(slot) == minute and (prior is None or prior < minute)
        next_time = self.next_after(max(now, prior) if prior else now)
        action = 'wait'
        if busy:
            action = 'busy'
        elif manual:
            action = 'manual'
        elif due:
            action = 'scheduled'
        return dict(action=action, consume_slot=minute.isoformat() if due else None,
                    next_local=next_time.isoformat() if next_time else None,
                    clock_reversed=prior is not None and prior > now)


@contextmanager
def exclusive_run(directory, *, state=False):
    """Keep the per-installation lock through the entire callback, even on failure."""
    root = Path(directory)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or root.is_symlink():
        raise ValueError('use a dedicated state directory')
    if os.name == 'posix' and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError('use a private directory owned by this user')
    path = root / ('schedule.lock' if state else 'audit.lock')
    if path.is_symlink():
        raise ValueError('invalid lock')
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0) |
                 getattr(os, 'O_NONBLOCK', 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('invalid lock file')
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, PermissionError):
            yield False
        else:
            yield True
    finally:
        os.close(fd)


def save_state(path, text):
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.slot-')
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name == 'posix':
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _reserve(schedule, directory, moment, *, busy, manual=False):
    from inventory_diff import read_bounded_file
    path = Path(directory) / 'last-slot.utc'
    with exclusive_run(directory, state=True) as reserved:
        if not reserved:
            return {'action': 'busy'}
        try:
            raw = read_bounded_file(path, 64, require_stable=True).decode('ascii')
        except FileNotFoundError:
            prior = None
        else:
            prior = instant(datetime.fromisoformat(raw))
            if prior.isoformat() != raw or prior.second or prior.microsecond:
                raise ValueError('invalid saved slot')
        decision = schedule.decide(moment, busy=busy, manual=manual, last_slot=prior)
        if decision['consume_slot']:
            save_state(path, decision['consume_slot'])
        return decision


def skip_current_slot(schedule, directory, moment):
    """Remember a paused minute without acquiring the audit lock or starting work."""
    return _reserve(schedule, directory, instant(moment), busy=True).get('consume_slot')


def dispatch(schedule, directory, callback, *, manual=False, clock=lambda: datetime.now(UTC)):
    """Caller supplies an explicitly selected job. No background process or retries."""
    with exclusive_run(directory) as acquired:
        # A scheduled tick during a long manual job still consumes its minute.
        start = instant(clock())
        decision = _reserve(schedule, directory, start, busy=not acquired, manual=manual)
        decision['started'] = decision['action'] in ('manual', 'scheduled')
        if decision['started']:
            try:
                callback()
            finally:
                # The foreground worker does not tick during a check. A restart in
                # its last minute must not run a missed calendar job a second time.
                if schedule.frequency != 'off':
                    end = instant(clock())
                    if end.replace(second=0, microsecond=0) > start:
                        final = _reserve(schedule, directory, end, busy=True)
                        if 'next_local' in final:
                            decision['next_local'] = final['next_local']
        return decision


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('frequency', choices=('off', 'daily', 'weekly', 'monthly'))
    parser.add_argument('--at', default='03:00')
    parser.add_argument('--zone', default='UTC')
    parser.add_argument('--day', type=int)
    args = parser.parse_args()
    try:
        schedule = Schedule(**vars(args))
        when = datetime.now(UTC)
        preview = []
        for _ in range(3):
            when = schedule.next_after(when)
            if when is None:
                break
            preview.append(when.isoformat())
        print(json.dumps(dict(preview_only=True, zone=args.zone, next_local=preview)))
    except (ValueError, OverflowError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
