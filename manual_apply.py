"""Explicitly add one selected domain to an existing Keenetic DNS route list."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import stat

from export_selection import domain_name
from inventory_diff import dns_configuration_revision, normalize
from keenetic_inventory import stable_inventory
from private_file import write_private_new

IDENTIFIER = re.compile(r'^[A-Za-z0-9_.-]{1,253}$')


def prepare(snapshot, group, interface, domain):
    if not isinstance(group, str) or not IDENTIFIER.fullmatch(group):
        raise ValueError('invalid group')
    if not isinstance(interface, str) or not IDENTIFIER.fullmatch(interface):
        raise ValueError('invalid interface')
    if domain_name(domain) != domain:
        raise ValueError('domain must be canonical')
    groups = normalize(snapshot)
    if group not in groups:
        raise ValueError('group not found')
    target = groups[group]
    routes = [dict(route) for route in sorted(target['routes'])]
    if not any(route.get('interface') == interface for route in routes):
        raise ValueError('group is not routed through the selected interface')
    already_present = domain in target['entries']
    if not already_present:
        for other in groups.values():
            for field in ('entries', 'excluded_entries'):
                for entry in other[field]:
                    existing = entry.lower().rstrip('.')
                    if (domain == existing or domain.endswith('.' + existing)
                            or existing.endswith('.' + domain)):
                        raise ValueError('domain overlaps an existing inclusion or exclusion')
    if not already_present and len(target['entries']) + len(target['excluded_entries']) >= 300:
        raise ValueError('group already has 300 entries')
    return {'group': group, 'domain': domain, 'interface': interface, 'routes': routes,
            'already_present': already_present, 'dns_configuration_revision': dns_configuration_revision(snapshot),
            'network_changes': False, 'actual_route_verified': False,
            'note': ('This changes a shared domain list, potentially affecting all clients and shared addresses. '
                     'Applying also saves the entire running router configuration. The DNS-only revision does not '
                     'check other settings, route order, device identity or concurrent edits. The advisory lock '
                     'coordinates this tool only, not other router administrators.')}


def ndmc(command):
    result = subprocess.run(['/bin/ndmc', '-c', command], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
    return result.returncode == 0


@contextmanager
def scanner_write_lock():
    """Serialize this tool's writers without creating a lock file."""
    import fcntl
    fd = os.open('/bin/ndmc', os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
            raise ValueError('unexpected router command executable')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def apply(group, interface, domain, expected_revision, backup_path, *,
          read=stable_inventory, command=ndmc, lock=scanner_write_lock):
    with lock():
        return _apply_locked(group, interface, domain, expected_revision, backup_path, read, command)


def _apply_locked(group, interface, domain, expected_revision, backup_path, read, command):
    if not isinstance(expected_revision, str) or not re.fullmatch(r'[0-9a-f]{64}', expected_revision):
        raise ValueError('invalid expected revision')
    before = read(source='rc')
    plan = prepare(before, group, interface, domain)
    if plan['dns_configuration_revision'] != expected_revision:
        raise ValueError('DNS configuration changed since preview')
    if plan['already_present']:
        return {'status': 'already_present', 'network_changes': False, 'saved_state_verified': False}
    if normalize(read(source='sc')) != normalize(before):
        raise ValueError('unsaved DNS changes exist')
    write_private_new(backup_path, json.dumps(before, ensure_ascii=False, indent=2) + '\n')
    latest = read(source='rc')
    if dns_configuration_revision(latest) != expected_revision:
        raise ValueError('DNS configuration changed after backup')
    expected = normalize(before)
    expected[group]['entries'].add(domain)
    try:
        command_ok = command('object-group fqdn ' + group + ' include ' + domain)
    except (OSError, subprocess.TimeoutExpired):
        command_ok = False
    try:
        after = read(source='rc')
        observed = normalize(after)
    except (OSError, ValueError, UnicodeError, TypeError, OverflowError, subprocess.TimeoutExpired):
        return {'status': 'write_result_unknown', 'network_changes': None, 'saved_state_verified': False}
    if observed != expected:
        return {'status': 'unexpected_or_missing_change', 'network_changes': None, 'saved_state_verified': False}
    if not command_ok:
        return {'status': 'observed_after_command_error', 'network_changes': True, 'saved_state_verified': False}
    try:
        if normalize(read(source='sc')) != normalize(before) or normalize(read(source='rc')) != expected:
            return {'status': 'conflict_before_save', 'network_changes': None, 'saved_state_verified': False}
    except (OSError, ValueError, UnicodeError, TypeError, OverflowError, subprocess.TimeoutExpired):
        return {'status': 'pre_save_check_failed', 'network_changes': None, 'saved_state_verified': False}
    try:
        save_ok = command('system configuration save')
    except (OSError, subprocess.TimeoutExpired):
        save_ok = False
    if not save_ok:
        return {'status': 'save_result_unknown', 'network_changes': True, 'saved_state_verified': False}
    try:
        saved = read(source='sc')
        current = read(source='rc')
        verified = normalize(saved) == expected and normalize(current) == expected
    except (OSError, ValueError, UnicodeError, TypeError, OverflowError, subprocess.TimeoutExpired):
        return {'status': 'save_result_unknown', 'network_changes': True, 'saved_state_verified': False}
    return {'status': 'saved_dns_fields_match' if verified else 'save_result_unknown',
            'network_changes': True, 'saved_state_verified': verified,
            'actual_route_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group', required=True)
    parser.add_argument('--interface', required=True)
    parser.add_argument('--domain', required=True)
    parser.add_argument('--apply', action='store_true', help='explicitly perform the one-domain change')
    parser.add_argument('--expected-revision', help='DNS configuration revision from the preview')
    parser.add_argument('--backup', type=Path, help='new private DNS-only snapshot, required for apply')
    args = parser.parse_args()
    try:
        if args.apply:
            if not args.expected_revision or args.backup is None:
                raise ValueError('apply requires the preview revision and a new backup path')
            if not hasattr(os, 'geteuid') or os.geteuid() != 0:
                raise ValueError('applying requires router administrator access')
            result = apply(args.group, args.interface, args.domain, args.expected_revision, args.backup)
        else:
            if args.expected_revision or args.backup is not None:
                raise ValueError('revision and backup are only used with apply')
            result = prepare(stable_inventory(source='rc'), args.group, args.interface, args.domain)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if not args.apply or result['status'] in ('already_present', 'saved_dns_fields_match') else 2
    except (OSError, UnicodeError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, 'Manual apply failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
