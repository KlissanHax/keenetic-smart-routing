"""Compare saved snapshots against an explicitly proposed manual domain import."""
import argparse
import json
from pathlib import Path
from datetime import datetime

from domain_policy import excluded_from_vpn
from export_selection import domain_name
from inventory_diff import compare, load_snapshot, normalize


def snapshot_source(snapshot):
    commands = snapshot.get('source_commands') if isinstance(snapshot, dict) else None
    for source in ('sc', 'rc'):
        if commands == ['show ' + source + ' object-group fqdn', 'show ' + source + ' dns-proxy route']:
            return source
    return None


def timestamps_ordered(before, after):
    try:
        first = datetime.fromisoformat(before.get('created_at'))
        second = datetime.fromisoformat(after.get('created_at'))
        if first.utcoffset() is None or second.utcoffset() is None:
            return False
        return first < second
    except (AttributeError, TypeError, ValueError, OverflowError):
        return False


def verify(before, after, group_name, names):
    if not isinstance(names, list) or not 1 <= len(names) <= 30:
        raise ValueError('select one to thirty domains')
    selected = [domain_name(name) for name in names]
    if len(set(selected)) != len(selected):
        raise ValueError('duplicate selected domain')
    old, new = normalize(before), normalize(after)
    if not isinstance(group_name, str) or group_name not in old or group_name not in new:
        raise ValueError('target group must exist in both snapshots')
    expected_additions = set(selected) - old[group_name]['entries']
    expected = {name: {'entries': set(group['entries']),
                       'excluded_entries': set(group['excluded_entries']),
                       'routes': set(group['routes'])} for name, group in old.items()}
    expected[group_name]['entries'].update(expected_additions)
    ru_in_target = sorted(entry for entry in new[group_name]['entries'] if excluded_from_vpn(entry))
    ru_in_routed_groups = [{'group': name, 'entries': sorted(entry for entry in group['entries'] if excluded_from_vpn(entry))}
                           for name, group in sorted(new.items()) if group['routes']
                           and any(excluded_from_vpn(entry) for entry in group['entries'])]
    before_source, after_source = snapshot_source(before), snapshot_source(after)
    sources_match = before_source is not None and before_source == after_source
    ordered = timestamps_ordered(before, after)
    return {'target_group': group_name, 'expected_additions': sorted(expected_additions),
            'already_present_exact': sorted(set(selected) - expected_additions),
            'expected_dns_lists_match': new == expected,
            'snapshot_sources_match': sources_match,
            'snapshot_timestamps_ordered': ordered,
            'before_source': before_source, 'after_source': after_source,
            'rollback_candidates_allowed_by_snapshots': sources_match and ordered and new == expected,
            'new_entries_seen_in_snapshot': bool(expected_additions) and expected_additions <= new[group_name]['entries'],
            'ru_entries_in_target': ru_in_target,
            'no_ru_in_target_snapshot': not ru_in_target,
            'ru_in_groups_with_dns_routes': ru_in_routed_groups,
            'observed_changes': compare(before, after)['changes'],
            'network_changes': False, 'live_state_verified': False,
            'actual_route_verified': False, 'route_order_verified': False, 'automatically_approved': False,
            'note': ('Textual comparison of saved DNS lists and associated DNS routes only; other '
                     'router configuration and route order are not checked. The snapshots may differ from live state. '
                     'Source labels and timestamps are self-reported and do not authenticate files or prove freshness. Not a backup, proof of effective routing, '
                     'absence of shared-IP effects, or permission to change configuration.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--group', required=True)
    parser.add_argument('domains', nargs='+')
    args = parser.parse_args()
    try:
        print(json.dumps(verify(load_snapshot(args.before), load_snapshot(args.after), args.group, args.domains),
                         ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Import verification failed: %s\n' % exc)


if __name__ == '__main__':
    main()
