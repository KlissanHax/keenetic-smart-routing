"""Plan a manual list import from saved data, without touching router settings."""
import argparse
import json
from pathlib import Path

from export_selection import MAX_QUEUE_BYTES, make_selection
from domain_policy import gaming_platform_scope, shared_platform_scope
from inventory_diff import load_snapshot, normalize, read_bounded_file
from rule_review import review_groups


def capacity(group, selected, limit):
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 10000:
        raise ValueError('limit must be an integer from 1 to 10000')
    existing = [name for name in selected if name in group['entries']]
    additions = [name for name in selected if name not in group['entries']]
    current = len(group['entries'])
    return {'assumed_limit': limit, 'current_entries': current,
            'excluded_entries_not_counted': len(group.get('excluded_entries', ())),
            'already_present_exact': existing, 'new_exact_entries': additions,
            'projected_entries': current + len(additions),
            'fits_assumed_limit': current + len(additions) <= limit}


def plan(queue, snapshot, group_name, names, limit):
    if not isinstance(group_name, str) or not group_name:
        raise ValueError('target group is required')
    selected = make_selection(queue, names)
    if len(selected) > 30:
        raise ValueError('at most 30 candidates per plan')
    groups = normalize(snapshot)
    created = snapshot.get('created_at')
    if not isinstance(created, str) or not 1 <= len(created) <= 40:
        raise ValueError('snapshot timestamp missing or invalid')
    if group_name not in groups:
        raise ValueError('target group not found in snapshot')
    group = groups[group_name]
    return {'snapshot_created_at': created, 'target_group': group_name,
            'configured_routes': [dict(route) for route in sorted(group['routes'])],
            **capacity(group, selected, limit),
            'shared_platform_warnings': [{'domain': name, **warning} for name in selected
                                         if (warning := shared_platform_scope(name))],
            'gaming_platform_warnings': [{'domain': name, **warning} for name in selected
                                         if (warning := gaming_platform_scope(name))],
            'overlaps': review_groups(groups, selected)['candidates'],
            'network_changes': False, 'automatically_approved': False,
            'note': ('Manual estimate from a saved snapshot and user-supplied limit only. '
                     'Snapshot may be stale; actual capacity, route, matching semantics and '
                     'shared IP effects are not verified. The estimate counts included entries only, '
                     'not exclusions or per-import limits. Nothing is imported.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('queue', type=Path)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('--group', required=True)
    parser.add_argument('--limit', type=int, required=True, help='assumed entry limit, verify for your router')
    parser.add_argument('domains', nargs='+')
    args = parser.parse_args()
    try:
        queue = json.loads(read_bounded_file(args.queue, MAX_QUEUE_BYTES).decode('utf-8-sig'))
        print(json.dumps(plan(queue, load_snapshot(args.snapshot), args.group, args.domains, args.limit), ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Import plan failed: %s\n' % exc)


if __name__ == '__main__':
    main()
