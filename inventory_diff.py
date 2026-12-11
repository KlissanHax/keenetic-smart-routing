"""Compare two locally saved Keenetic inventory snapshots; never change routes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat

MAX_BYTES = 2 * 1024 * 1024
MAX_GROUPS = 1000
MAX_ENTRIES = 30000


def open_regular_file(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError('symlink input is not supported')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    source = os.fdopen(fd, 'rb')
    try:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('input must be a regular file')
        return source
    except Exception:
        source.close()
        raise


def read_bounded_file(path, limit, require_stable=False):
    with open_regular_file(path) as source:
        before = os.fstat(source.fileno())
        if before.st_size > limit:
            raise ValueError('input must be a bounded regular file')
        raw = source.read(limit + 1)
        if require_stable:
            after = os.fstat(source.fileno())
            fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
            if any(getattr(before, field) != getattr(after, field) for field in fields):
                raise ValueError('input changed while being read')
    if len(raw) > limit:
        raise ValueError('input exceeds size limit')
    return raw


def load_snapshot(path):
    return json.loads(read_bounded_file(path, MAX_BYTES, require_stable=True).decode('utf-8-sig'))


def normalize(snapshot):
    if not isinstance(snapshot, dict) or snapshot.get('network_changes') is not False:
        raise ValueError('invalid snapshot')
    groups = snapshot.get('groups')
    if not isinstance(groups, list) or len(groups) > MAX_GROUPS:
        raise ValueError('invalid group list')
    result = {}
    total = 0
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get('name'), str) or not 1 <= len(group['name']) <= 253 or group['name'] in result:
            raise ValueError('invalid or duplicate group')
        parsed = {}
        for field in ('entries', 'excluded_entries'):
            items = group.get(field)
            if not isinstance(items, list) or any(not isinstance(i, str) or not 1 <= len(i) <= 253 for i in items):
                raise ValueError('snapshot does not contain full valid entries')
            if len(set(items)) != len(items):
                raise ValueError('duplicate entries')
            parsed[field] = set(items)
            total += len(items)
        routes = group.get('routes')
        if not isinstance(routes, list) or len(routes) > 1000:
            raise ValueError('invalid routes')
        parsed_routes = []
        for route in routes:
            if (not isinstance(route, dict) or not isinstance(route.get('interface'), str)
                    or not set(route) <= {'interface', 'policy', 'auto', 'reject'}
                    or any(not isinstance(v, str) or len(v) > 253 for v in route.values())):
                raise ValueError('invalid route')
            parsed_routes.append(tuple(sorted(route.items())))
        if len(set(parsed_routes)) != len(parsed_routes):
            raise ValueError('duplicate routes')
        parsed['routes'] = set(parsed_routes)
        result[group['name']] = parsed
    if total > MAX_ENTRIES:
        raise ValueError('too many entries')
    return result


def snapshot_fingerprint(snapshot):
    """Identify the same saved JSON data; never identify the router or live state."""
    normalize(snapshot)
    raw = json.dumps(snapshot, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    return hashlib.sha256(raw).hexdigest()


def dns_configuration_revision(snapshot):
    """Fingerprint parsed DNS list contents only, ignoring timestamps and list order."""
    groups = normalize(snapshot)
    canonical = []
    for name in sorted(groups):
        group = groups[name]
        canonical.append({'name': name, 'entries': sorted(group['entries']),
                          'excluded_entries': sorted(group['excluded_entries']),
                          'routes': [dict(route) for route in sorted(group['routes'])]})
    raw = json.dumps(canonical, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('ascii')
    return hashlib.sha256(raw).hexdigest()


def compare(before, after):
    old, new = normalize(before), normalize(after)
    changes = []
    empty = {'entries': set(), 'excluded_entries': set(), 'routes': set()}
    for name in sorted(old.keys() | new.keys()):
        previous, current = old.get(name, empty), new.get(name, empty)
        change = {'group': name, 'group_added': name not in old, 'group_removed': name not in new}
        for field in ('entries', 'excluded_entries', 'routes'):
            added, removed = sorted(current[field] - previous[field]), sorted(previous[field] - current[field])
            if field == 'routes':
                added, removed = [dict(x) for x in added], [dict(x) for x in removed]
            change[field + '_added'], change[field + '_removed'] = added, removed
        if change['group_added'] or change['group_removed'] or any(change[f + suffix] for f in ('entries', 'excluded_entries', 'routes') for suffix in ('_added', '_removed')):
            changes.append(change)
    return {'changes': changes, 'network_changes': False,
            'scope': 'saved DNS configuration snapshots only; not a backup or effective route test'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--summary', action='store_true', help='show counts without private names')
    args = parser.parse_args()
    try:
        result = compare(load_snapshot(args.before), load_snapshot(args.after))
        if args.summary:
            result['changes'] = [{k: (len(v) if isinstance(v, list) else v)
                                  for k, v in change.items() if k != 'group'} for change in result['changes']]
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, ValueError, UnicodeError) as exc:
        parser.exit(1, 'Comparison failed: %s\n' % exc)


if __name__ == '__main__':
    main()
