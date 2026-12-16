"""Explicitly add one selected domain to an existing Keenetic DNS route list."""
import argparse
import hashlib
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import stat

from export_selection import domain_name
from inventory_diff import dns_configuration_revision, normalize, load_snapshot, read_bounded_file
from keenetic_inventory import stable_inventory
from private_file import write_private_new
from save_guard import SaveGuard, PendingChanges, ConfigurationUnavailable

IDENTIFIER = re.compile(r'^[A-Za-z0-9_.-]{1,253}$')


class RuleConflict(ValueError):
    def __init__(self, group, field, entry):
        super().__init__('domain overlaps an existing inclusion or exclusion')
        self.group = group
        self.excluded = field == 'excluded_entries'
        self.entry = entry


class CapacityError(ValueError):
    pass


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
        for name, other in groups.items():
            for field in ('entries', 'excluded_entries'):
                for entry in sorted(other[field]):
                    existing = entry.lower().rstrip('.')
                    if (domain == existing or domain.endswith('.' + existing)
                            or existing.endswith('.' + domain)):
                        raise RuleConflict(name, field, entry)
    if not already_present and len(target['entries']) + len(target['excluded_entries']) >= 300:
        raise CapacityError('group already has 300 entries')
    return {'group': group, 'domain': domain, 'interface': interface, 'routes': routes,
            'rows_used': len(target['entries']) + len(target['excluded_entries']),
            'already_present': already_present, 'dns_configuration_revision': dns_configuration_revision(snapshot),
            'network_changes': False, 'actual_route_verified': False,
            'note': ('This changes a shared domain list, potentially affecting all clients and shared addresses. '
                     'Applying also saves the entire running router configuration. The DNS-only revision does not '
                     'check other settings, route order, device identity or concurrent edits. The advisory lock '
                     'coordinates this tool only, not other router administrators.')}


def proposal(plan):
    """Minimal read-only handoff. No paths, commands or other list entries."""
    if plan['already_present'] or len(plan['routes']) != 1:
        raise ValueError('proposal requires a new entry and one route')
    return {'kind': 'dns-preview-v1', 'group': plan['group'], 'interface': plan['interface'],
            'domain': plan['domain'], 'revision': plan['dns_configuration_revision'],
            'network_changes': False, 'automatically_approved': False}


def proposal_digest(data):
    """Compare with the separately displayed preview. This is not a signature."""
    canonical = json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(canonical.encode('ascii')).hexdigest()


def check_proposal(snapshot, data):
    if (not isinstance(data, dict) or data.get('network_changes') is not False
            or data.get('automatically_approved') is not False):
        raise ValueError('invalid preview')
    plan = prepare(snapshot, data.get('group'), data.get('interface'), data.get('domain'))
    if proposal(plan) != data:
        raise ValueError('invalid or stale preview')
    return plan


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate field in proposal')
    return result


class ControlCheckFailed(ValueError):
    """Only fixed messages may be displayed in the terminal."""


def check_controls(options, domain, expected=None, *, now=None):
    """Rebuild the verdict from a local paired series. Never trust its saved label."""
    from control_review import DeferredCandidate, review_candidate
    path, context, first, second, *dns = options
    if dns:
        from dns_compare import dns_proposal_guard, read_dns_comparison
        dns_path, dns_digest = dns
        comparison = read_dns_comparison(Path(dns_path), expected=dns_digest)
        moment = datetime.fromisoformat(now) if now else datetime.now(timezone.utc)
        if comparison['domain'] != domain or dns_proposal_guard(comparison, domain, (first, second), moment):
            raise ControlCheckFailed('Review DNS answers for the selected domain and interfaces before adding a route.')
    raw = read_bounded_file(Path(path), 512 * 1024, require_stable=True)
    digest = hashlib.sha256(raw).hexdigest()
    if expected is not None and digest != expected:
        raise ControlCheckFailed('Paired file differs from preview. Review the original file again.')
    series = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
    try:
        review_candidate(series, domain, context, first, second, now or datetime.now(timezone.utc).isoformat())
    except DeferredCandidate as exc:
        message = {
            'domain': 'The evidence is for a different domain.',
            'interfaces': 'Check the interface names and their order.',
            'expired': 'Check device clocks and repeat the expired measurements.',
            'exits': 'Cannot establish separate exits. Check the VPN and repeat the series.',
            'context': 'Check the network label and paired evidence.',
            'control_unhealthy': 'The reference check failed. Check connectivity before retrying.',
            'first_interface_responded': 'The first path responded. Leave the route unchanged.',
            'http_policy_review': 'HTTP access denial requires manual investigation.',
        }.get(str(exc), 'Need three recent matching failures and successful reference checks.')
        raise ControlCheckFailed(message) from exc
    return digest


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
          read=stable_inventory, command=ndmc, lock=scanner_write_lock, controls=None, expected_series=None):
    if (controls is None) != (expected_series is None):
        raise ValueError('controls and reviewed digest required together')
    with lock():
        if controls is None:
            return _apply_locked(group, interface, domain, expected_revision, backup_path, read, command)
        def recheck():
            check_controls(controls, domain, expected_series)
        recheck()
        result = _apply_locked(group, interface, domain, expected_revision, backup_path, read, command, recheck)
        result['checked_series_sha256'] = expected_series
        return result


def _apply_locked(group, interface, domain, expected_revision, backup_path, read, command, recheck=None):
    if not isinstance(expected_revision, str) or not re.fullmatch(r'[0-9a-f]{64}', expected_revision):
        raise ValueError('invalid expected revision')
    before = read(source='rc')
    plan = prepare(before, group, interface, domain)
    if plan['dns_configuration_revision'] != expected_revision:
        raise ValueError('DNS configuration changed since preview')
    if plan['already_present']:
        return {'status': 'already_present', 'network_changes': False, 'saved_state_verified': False}
    if len(plan['routes']) != 1:
        raise ValueError('ambiguous group routes')
    expected = normalize(before)
    expected[group]['entries'].add(domain)
    result = _commit_change(before, expected, backup_path, read, command,
                            'object-group fqdn ' + group + ' include ' + domain, recheck)
    if result['saved_state_verified']:
        result['receipt'] = {'kind': 'manual-add-v1', 'group': group, 'domain': domain,
                             'interface': interface, 'before': expected_revision,
                             'after': result.pop('verified_revision')}
    return result


def read_receipt(path, *, removal=False):
    key = 'removal_receipt' if removal else 'receipt'
    kind = 'manual-remove-v1' if removal else 'manual-add-v1'
    raw = read_bounded_file(path, 8192, require_stable=True)
    data = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
    if (not isinstance(data, dict) or data.get('status') != 'saved_dns_fields_match'
            or data.get('saved_state_verified') is not True or data.get('network_changes') is not True
            or data.get('actual_route_verified') is not False or not isinstance(data.get(key), dict)):
        raise ValueError('missing verified operation result')
    receipt = data[key]
    if (set(receipt) != {'kind', 'group', 'interface', 'domain', 'before', 'after'}
            or receipt['kind'] != kind
            or removal and data.get('verified_revision') != receipt['after']
            or not all(isinstance(value, str) for value in receipt.values())):
        raise ValueError('invalid operation receipt')
    return receipt


def undo_plan(original, current, receipt, group, interface, domain):
    plan = prepare(original, group, interface, domain)
    if plan['already_present']:
        raise ValueError('cannot undo a pre-existing entry')
    revision = dns_configuration_revision(current)
    if receipt != {'kind': 'manual-add-v1', 'group': group, 'domain': domain,
                   'interface': interface, 'before': plan['dns_configuration_revision'], 'after': revision}:
        raise ValueError('receipt mismatch')
    expected = normalize(original)
    expected[group]['entries'].add(domain)
    if normalize(current) != expected:
        raise ValueError('unexpected changes since addition')
    return dict(plan, operation='remove', dns_configuration_revision=revision,
                rows_used=plan['rows_used'] + 1, already_present=True)


def undo(original, receipt, group, interface, domain, expected_revision, backup_path, *,
         read=stable_inventory, command=ndmc, lock=scanner_write_lock, cleanup=None, expected_cleanup=None, protect_file=None):
    recheck = None
    if cleanup is not None or expected_cleanup is not None or protect_file is not None:
        if not cleanup or not expected_cleanup:
            raise ValueError('cleanup requires both evidence and reviewed digest')
        from cleanup_review import check_files
        def recheck():
            check_files(original, receipt, cleanup, expected_cleanup, protect_file=protect_file)
    with lock():
        current = read(source='rc')
        plan = undo_plan(original, current, receipt, group, interface, domain)
        if expected_revision != plan['dns_configuration_revision']:
            raise ValueError('stale undo preview')
        if recheck:
            recheck()
        result = _commit_change(current, normalize(original), backup_path, read, command,
                                'object-group fqdn ' + group + ' no include ' + domain, recheck=recheck)
        if result['saved_state_verified']:
            result['removal_receipt'] = dict(kind='manual-remove-v1', group=group, domain=domain,
                                             interface=interface, before=expected_revision,
                                             after=result['verified_revision'])
        return result


def restore_plan(backup, current, receipt, group, interface, domain):
    """Reconstruct the original removal, preserving unrelated later edits."""
    original = prepare(backup, group, interface, domain)
    if not original['already_present'] or len(original['routes']) != 1:
        raise ValueError('missing or ambiguous prior entry')
    removed = dict(backup, groups=[
        dict(item, entries=[name for name in item['entries'] if name != domain])
        if item['name'] == group else item for item in backup['groups']])
    after = dns_configuration_revision(removed)
    if receipt != dict(kind='manual-remove-v1', group=group, interface=interface,
                       domain=domain, before=original['dns_configuration_revision'], after=after):
        raise ValueError('removal receipt mismatch')
    plan = prepare(current, group, interface, domain)
    if plan['already_present'] or plan['routes'] != original['routes']:
        raise ValueError('already restored or route changed')
    return dict(plan, operation='restore', other_dns_edits=plan['dns_configuration_revision'] != after)


def restore(backup, receipt, group, interface, domain, expected_revision, backup_path, *,
            read=stable_inventory, command=ndmc, lock=scanner_write_lock):
    with lock():
        plan = restore_plan(backup, read(source='rc'), receipt, group, interface, domain)
        if expected_revision != plan['dns_configuration_revision']:
            raise ValueError('stale restore preview')
        return _apply_locked(group, interface, domain, expected_revision, backup_path, read, command)


def _commit_change(before, expected, backup_path, read, command, change, recheck=None):
    expected_revision = dns_configuration_revision(before)
    if normalize(read(source='sc')) != normalize(before):
        raise ValueError('unsaved DNS changes exist')
    # The real CLI always uses ndmc. In-memory fixtures supply their own command backend.
    guard = SaveGuard(change) if command is ndmc else None
    write_private_new(backup_path, json.dumps(before, ensure_ascii=False, indent=2) + '\n', sync=True)
    if load_snapshot(backup_path) != before:
        raise ValueError('backup did not round-trip')
    if recheck is not None:
        recheck()
    latest = read(source='rc')
    if dns_configuration_revision(latest) != expected_revision:
        raise ValueError('DNS configuration changed after backup')
    if guard and not guard.matches(False, False):
        raise PendingChanges()
    try:
        command_ok = command(change)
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
        if guard and not guard.matches(True, False):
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
        if verified and guard:
            verified = guard.matches(True, True)
    except (OSError, ValueError, UnicodeError, TypeError, OverflowError, subprocess.TimeoutExpired):
        return {'status': 'save_result_unknown', 'network_changes': True, 'saved_state_verified': False}
    return {'verified_revision': dns_configuration_revision(current) if verified else None,
            'status': 'saved_dns_fields_match' if verified else 'save_result_unknown',
            'network_changes': True, 'saved_state_verified': verified,
            'actual_route_verified': False}


def run_with_result_file(path, operation):
    """Reserve a private output before mutation. Keep the receipt on stdout on write failure."""
    if path is None:
        return operation(), None
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
    fd = os.open(path, flags, 0o600)
    result = None
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as target:
            result = operation()
            target.write(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
            target.flush()
            os.fsync(target.fileno())
        if load_snapshot(path) != result:
            return result, False
    except (OSError, ValueError, UnicodeError, RecursionError):
        if result is None:
            raise
        return result, False
    return result, True


def confirm_operation(args, original, receipt):
    """Ask about an immutable change before reserving output or acquiring the write lock."""
    from confirm_change import require_operator, prompt
    require_operator(args.panel_identity)
    if any(os.path.lexists(path) for path in (args.backup, args.result_out)):
        raise ValueError('output already exists')
    current = stable_inventory(source='rc')
    params = (args.group, args.interface, args.domain)
    if args.restore:
        plan = restore_plan(original, current, receipt, *params)
        basis = 'receipt'
    elif args.undo:
        plan = undo_plan(original, current, receipt, *params)
        basis = 'receipt'
        if args.require_cleanup:
            from cleanup_review import check_files
            check_files(original, receipt, args.require_cleanup, args.expected_cleanup_sha256, protect_file=args.protect_file)
            basis = 'cleanup'
    else:
        plan = prepare(current, *params)
        if plan['already_present'] or len(plan['routes']) != 1:
            raise ValueError('no unique addition')
        basis = 'controls' if args.require_controls else 'manual'
    if plan['dns_configuration_revision'] != args.expected_revision:
        raise ValueError('stale preview')
    view = dict(kind='change', operation=plan.get('operation', 'add'), basis=basis,
                revision=args.expected_revision, rows_used=plan['rows_used'], domain=args.domain,
                group=args.group, interface=args.interface, later_edits=plan.get('other_dns_edits', False))
    return prompt(view, identity=args.panel_identity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group')
    parser.add_argument('--interface')
    parser.add_argument('--domain')
    parser.add_argument('--proposal', type=Path, help='preview a single dashboard proposal against running DNS')
    parser.add_argument('--apply', action='store_true', help='explicitly perform the one-domain change')
    parser.add_argument('--browser-confirm', action='store_true', help='require one-time confirmation before applying')
    parser.add_argument('--panel-identity', nargs=2, type=int, metavar=('UID', 'GID'))
    parser.add_argument('--expected-revision', help='DNS configuration revision from the preview')
    parser.add_argument('--expected-proposal-sha256', help='bind a manual addition to an independently reviewed preview')
    parser.add_argument('--require-controls', nargs=4, metavar=('FILE', 'CONTEXT', 'WAN', 'VPN'),
                        help='re-evaluate a trusted local target and control series')
    parser.add_argument('--require-dns', nargs=2, metavar=('FILE', 'SHA256'),
                        help='require this exact DNS comparison with the paired controls')
    parser.add_argument('--expected-series-sha256', help='paired file digest from strict preview')
    parser.add_argument('--backup', type=Path, help='new private DNS-only snapshot, required for apply')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--undo', type=Path, help='original backup from the successful addition')
    mode.add_argument('--restore', type=Path, help='snapshot saved immediately before the verified removal')
    parser.add_argument('--protect-file', type=Path, help='local protected domains for strict cleanup')
    parser.add_argument('--require-cleanup', nargs=7,
                        metavar=('SNAPSHOT', 'NOTES', 'REPORT', 'SERIES', 'CONTEXT', 'WAN', 'VPN'))
    parser.add_argument('--expected-cleanup-sha256', help='reviewed cleanup digest for one undo')
    parser.add_argument('--cleanup-route', help='explicitly map the Linux VPN device to this Keenetic interface')
    parser.add_argument('--result-out', type=Path, help='new private JSON operation result for later review or undo')
    parser.add_argument('--result', type=Path, help='trusted JSON result of the addition or removal')
    args = parser.parse_args()
    try:
        if args.protect_file is not None and not args.require_cleanup:
            parser.error('protected domains require strict cleanup review')
        if args.require_dns:
            if not args.require_controls or not re.fullmatch('[a-f0-9]{64}', args.require_dns[1]):
                parser.error('DNS comparison requires controls and the reviewed SHA256')
            args.require_controls.extend(args.require_dns)
        if args.cleanup_route is not None:
            if not args.require_cleanup or args.cleanup_route != args.interface:
                parser.error('cleanup route must match the selected Keenetic interface')
            args.require_cleanup.append(args.cleanup_route)
        if args.browser_confirm != bool(args.panel_identity) or args.browser_confirm and not (args.apply and args.result_out):
            parser.error('browser confirmation requires apply, panel identity and result output')
        if args.restore and (args.proposal or args.expected_proposal_sha256 or args.require_controls
                             or args.apply and not args.result_out):
            parser.error('restore requires its own preview and a new result output for apply')
        if args.require_cleanup is not None or args.expected_cleanup_sha256 is not None:
            if (not args.require_cleanup or not args.undo or not args.result or args.proposal or args.require_controls
                    or args.apply != (args.expected_cleanup_sha256 is not None)
                    or args.apply and (not args.result_out or not re.fullmatch('[a-f0-9]{64}', args.expected_cleanup_sha256))):
                parser.error('cleanup requires undo and receipt, plus a digest and result output only for apply')
        if args.require_controls:
            if not args.proposal and not (args.apply and args.expected_proposal_sha256 and args.expected_series_sha256):
                parser.error('controls require proposal preview or a reviewed addition with both digests')
        if args.expected_series_sha256 is not None and not (args.require_controls and args.apply):
            parser.error('series digest requires controls and apply')
        if args.expected_proposal_sha256 is not None and (
                not args.apply or args.undo or args.proposal or args.result_out is None):
            parser.error('proposal digest requires a manual addition with a result file')
        if args.result_out is not None:
            if not args.apply or args.backup is None or args.result_out.resolve() == args.backup.resolve():
                parser.error('result output requires apply and a separate backup path')
        if args.proposal is not None:
            if any(value is not None for value in (args.undo, args.result, args.group, args.interface,
                                                    args.domain, args.expected_revision, args.backup)) or args.apply:
                parser.error('proposal is for preview only and takes no additional options')
            raw = read_bounded_file(args.proposal, 4096, require_stable=True)
            data = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
            result = check_proposal(stable_inventory(source='rc'), data)
            result['proposal_sha256'] = proposal_digest(data)
            if args.require_controls:
                result['series_sha256'] = check_controls(args.require_controls, result['domain'])
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if not (args.group and args.interface and args.domain):
            parser.error('group, interface and domain are required')
        if bool(args.undo or args.restore) != bool(args.result):
            raise ValueError('reversal requires both original backup and result')
        original = receipt = None
        if args.undo or args.restore:
            original = load_snapshot(args.undo or args.restore)
            receipt = read_receipt(args.result, removal=bool(args.restore))
        if args.apply:
            if not args.expected_revision or args.backup is None:
                raise ValueError('apply requires the preview revision and a new backup path')
            if not hasattr(os, 'geteuid') or os.geteuid() != 0:
                raise ValueError('applying requires router administrator access')
            params = (args.group, args.interface, args.domain, args.expected_revision, args.backup)
            if args.expected_proposal_sha256 is not None:
                preview = prepare(stable_inventory(source='rc'), args.group, args.interface, args.domain)
                if (preview['dns_configuration_revision'] != args.expected_revision
                        or proposal_digest(proposal(preview)) != args.expected_proposal_sha256):
                    raise ValueError('reviewed proposal does not match')
            if args.require_controls:
                check_controls(args.require_controls, args.domain, args.expected_series_sha256)
            if args.browser_confirm and confirm_operation(args, original, receipt) != 'confirm':
                print('Not confirmed. No change requested.')
                return 2
            def operation():
                if args.restore:
                    return restore(original, receipt, *params)
                if args.require_cleanup:
                    return undo(original, receipt, *params, cleanup=args.require_cleanup,
                                expected_cleanup=args.expected_cleanup_sha256, protect_file=args.protect_file)
                if args.require_controls:
                    return apply(*params, controls=args.require_controls, expected_series=args.expected_series_sha256)
                return undo(original, receipt, *params) if args.undo else apply(*params)
            result, recorded = run_with_result_file(args.result_out, operation)
        else:
            if args.expected_revision or args.backup is not None:
                raise ValueError('revision and backup are only used with apply')
            current = stable_inventory(source='rc')
            params = (args.group, args.interface, args.domain)
            if args.restore:
                result = restore_plan(original, current, receipt, *params)
            else:
                result = undo_plan(original, current, receipt, *params) if args.undo else prepare(current, *params)
            if args.require_cleanup:
                from cleanup_review import check_files
                result['cleanup_sha256'] = check_files(original, receipt, args.require_cleanup, protect_file=args.protect_file)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.apply and recorded is False:
            parser.exit(3, 'Result file could not be verified. Preserve JSON from stdout and inspect state. Do not retry blindly.\n')
        return 0 if not args.apply or result['status'] in ('already_present', 'saved_dns_fields_match') else 2
    except ControlCheckFailed as exc:
        parser.exit(1, 'No change sent. ' + str(exc) + '\n')
    except PendingChanges:
        parser.exit(1, 'No change sent. Running and startup configuration differ or changed. Review unsaved edits.\n')
    except ConfigurationUnavailable:
        parser.exit(1, 'No change sent. Full configuration comparison unavailable. Check save_guard.py.\n')
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError, OverflowError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, 'Manual apply failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
