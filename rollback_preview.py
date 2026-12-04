"""Preview conservative rollback of a manual DNS-list import; never change settings."""
import argparse
import json
from pathlib import Path

from inventory_diff import load_snapshot
from verify_import import verify


def preview(before, current, group, names):
    check = verify(before, current, group, names)
    matches = check['rollback_candidates_allowed_by_snapshots']
    return {'target_group': group,
            'snapshot_matches_expected': matches,
            'snapshot_sources_match': check['snapshot_sources_match'],
            'snapshot_timestamps_ordered': check['snapshot_timestamps_ordered'],
            'entries_that_would_be_removed': check['expected_additions'] if matches else [],
            'already_present_before': check['already_present_exact'],
            'observed_changes_for_review': [] if matches else check['observed_changes'],
            'network_changes': False, 'route_order_verified': False, 'automatically_approved': False,
            'note': ('Preview compares only saved DNS-list snapshots, which may not represent live state. '
                     'Route order is not verified. It cannot create backups, change settings, guarantee routing or perform rollback. '
                     'Unknown or differing sources, unverified timestamp order and unexpected changes require separate review.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('current', type=Path)
    parser.add_argument('--group', required=True)
    parser.add_argument('domains', nargs='+')
    args = parser.parse_args()
    try:
        result = preview(load_snapshot(args.before), load_snapshot(args.current), args.group, args.domains)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result['snapshot_matches_expected'] else 2
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Rollback preview failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
