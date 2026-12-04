"""Interpret a hypothetical/manual operation using saved snapshots only."""
import argparse
import json
from pathlib import Path

from export_selection import domain_name
from inventory_diff import load_snapshot, normalize
from verify_import import verify


def audit(before, after, group, domain, operation_result):
    """Never retry, apply, roll back, or claim a live router state."""
    if operation_result not in ('success', 'error', 'unknown'):
        raise ValueError('invalid operation result')
    selected = domain_name(domain)
    if selected != domain:
        raise ValueError('domain must be canonical')
    baseline = normalize(before)
    if not isinstance(group, str) or group not in baseline:
        raise ValueError('group is absent in baseline')
    if selected in baseline[group]['entries']:
        raise ValueError('domain already present in baseline')
    if after is None:
        state = 'post_state_unavailable'
    else:
        current = normalize(after)
        comparison = verify(before, after, group, [domain])
        if not comparison['snapshot_sources_match'] or not comparison['snapshot_timestamps_ordered']:
            state = 'snapshots_not_comparable'
        elif current == baseline:
            state = 'no_text_change_observed'
        elif not comparison['expected_dns_lists_match']:
            state = 'unexpected_text_changes'
        elif operation_result == 'success':
            state = 'expected_text_change_observed_after_success'
        elif operation_result == 'error':
            state = 'expected_text_change_observed_after_error'
        else:
            state = 'expected_text_change_observed_after_unknown_result'
    return {'state': state, 'operation_result': operation_result,
            'network_changes': False, 'automatically_approved': False,
            'retry_allowed': False, 'automatic_rollback_allowed': False,
            'live_state_verified': False, 'actual_route_verified': False,
            'note': ('User-supplied historical files and operation result only. Snapshot authenticity, '
                     'freshness, ordering beyond metadata, route order, ownership and packet path are not '
                     'verified. An error may follow an applied change; no retry or rollback is authorized.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('--after', type=Path, help='optional saved snapshot after the operation')
    parser.add_argument('--group', required=True)
    parser.add_argument('--domain', required=True)
    parser.add_argument('--result', choices=('success', 'error', 'unknown'), required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(audit(load_snapshot(args.before), load_snapshot(args.after) if args.after else None,
                               args.group, args.domain, args.result), ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'Operation audit failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
