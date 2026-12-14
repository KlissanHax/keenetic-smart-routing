"""Plan a manual list import from saved data, without touching router settings."""
import argparse
import json
from pathlib import Path
from datetime import datetime, timezone

from confirmation import evaluate
from export_selection import MAX_QUEUE_BYTES, make_selection
from domain_policy import gaming_platform_scope, shared_platform_scope
from inventory_diff import load_snapshot, normalize, read_bounded_file
from rule_review import review_groups


def clustered_domains(queue, selected):
    flagged = {row['domain'] for row in queue['candidates']
               if isinstance(row, dict) and isinstance(row.get('domain'), str)
               and row.get('clustered_failure') is True}
    return [name for name in selected if name in flagged]


def capacity(group, selected, limit):
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 10000:
        raise ValueError('limit must be an integer from 1 to 10000')
    existing = [name for name in selected if name in group['entries']]
    additions = [name for name in selected if name not in group['entries']]
    current = len(group['entries'])
    exclusions = len(group.get('excluded_entries', ()))
    projected_rows = current + exclusions + len(additions)
    return {'assumed_limit': limit, 'current_entries': current,
            'excluded_entries_not_counted': 0, 'excluded_entries_counted': exclusions,
            'current_rows': current + exclusions, 'projected_rows': projected_rows,
            'already_present_exact': existing, 'new_exact_entries': additions,
            'projected_entries': current + len(additions),
            'fits_assumed_limit': projected_rows <= limit}


def plan(queue, snapshot, group_name, names, limit, confirmation_run=None, now=None):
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
    last_responses = [name for name in selected if any(
        isinstance(entry, dict) and entry.get('domain') == name and entry.get('last_result') == 'responded'
        for entry in queue['candidates'])]
    mixed_last_2xx = [name for name in selected if any(
        isinstance(entry, dict) and entry.get('domain') == name and entry.get('last_result') == 'http_mixed_results'
        and type(entry.get('last_attempt_http_status')) is int and 200 <= entry['last_attempt_http_status'] < 300
        for entry in queue['candidates'])]
    uncertain_order = [name for name in selected if any(
        isinstance(entry, dict) and entry.get('domain') == name and entry.get('log_time_order_uncertain') is not False
        for entry in queue['candidates'])]
    confirmation = None
    if confirmation_run is not None:
        if (len(selected) != 1 or not isinstance(confirmation_run, dict)
                or confirmation_run.get('network_changes') is not False
                or confirmation_run.get('automatically_approved') is not False
                or 'error_type' not in confirmation_run or confirmation_run.get('error_type') is not None
                or not isinstance(confirmation_run.get('review'), dict)
                or not isinstance(confirmation_run.get('comparisons'), list)
                or not 1 <= len(confirmation_run['comparisons']) <= 20):
            raise ValueError('confirmation must be a complete series for one selected domain')
        source_review = confirmation_run['review']
        if (source_review.get('network_changes') is not False
                or source_review.get('automatically_approved') is not False
                or source_review.get('blocking_confirmed') is not False
                or source_review.get('target_route_verified', False) is not False
                or source_review.get('service_content_verified', False) is not False
                or source_review.get('same_network_verified', False) is not False
                or source_review.get('first_is_direct_verified', False) is not False):
            raise ValueError('invalid confirmation safety metadata')
        current_time = now if now is not None else datetime.now(timezone.utc).isoformat()
        confirmation = evaluate(confirmation_run['comparisons'], source_review.get('minimum_gap_seconds'),
                                current_time, source_review.get('max_age_seconds'))
        if confirmation['domain'] != selected[0]:
            raise ValueError('confirmation targets a different domain')
        from control_review import paired_context
        confirmation.update(paired_context(confirmation_run, current_time))
    return {'snapshot_created_at': created, 'target_group': group_name,
            'configured_routes': [dict(route) for route in sorted(group['routes'])],
            **capacity(group, selected, limit),
            'shared_platform_warnings': [{'domain': name, **warning} for name in selected
                                         if (warning := shared_platform_scope(name))],
            'gaming_platform_warnings': [{'domain': name, **warning} for name in selected
                                         if (warning := gaming_platform_scope(name))],
            'overlaps': review_groups(groups, selected)['candidates'],
            'possible_network_outage': clustered_domains(queue, selected),
            'last_log_record_http_response': last_responses,
            'mixed_last_attempt_2xx': mixed_last_2xx,
            'latest_record_includes_2xx': [name for name in selected if any(
                isinstance(row, dict) and row.get('domain') == name and row.get('latest_includes_2xx') is True
                for row in queue['candidates'])],
            'log_time_order_unverified': uncertain_order,
            'confirmation_review': confirmation,
            'network_changes': False, 'automatically_approved': False,
            'note': ('Manual estimate from a saved snapshot and user-supplied limit only. '
                     'Snapshot may be stale; actual capacity, route, matching semantics and '
                     'shared IP effects are not verified. The estimate counts inclusions and exclusions, '
                     'without verifying per-import limits. Nothing is imported.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('queue', type=Path)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('--group', required=True)
    parser.add_argument('--limit', type=int, required=True, help='assumed entry limit, verify for your router')
    parser.add_argument('--confirmation', type=Path, help='optional saved series for one selected domain')
    parser.add_argument('domains', nargs='+')
    args = parser.parse_args()
    try:
        queue = json.loads(read_bounded_file(args.queue, MAX_QUEUE_BYTES, require_stable=True).decode('utf-8-sig'))
        confirmation = (json.loads(read_bounded_file(args.confirmation, 65536, require_stable=True).decode('utf-8-sig'))
                        if args.confirmation else None)
        print(json.dumps(plan(queue, load_snapshot(args.snapshot), args.group, args.domains, args.limit,
                              confirmation_run=confirmation), ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Import plan failed: %s\n' % exc)


if __name__ == '__main__':
    main()
