"""Inspect an explicitly declared managed group; never change router settings."""
import argparse
import ipaddress
import json
from pathlib import Path
import re

from export_selection import domain_name
from domain_policy import gaming_platform_scope, shared_platform_scope
from inventory_diff import load_snapshot, normalize, read_bounded_file
from rule_review import review_groups
from verify_import import snapshot_source, timestamps_ordered

NAME = re.compile(r'^[A-Za-z0-9_.-]{1,253}$')
MAX_ENTRIES = 300
MAX_OVERLAP_COMPARISONS = 50000
MAX_OTHER_ENTRIES = 5000

# These limitations still apply to every local preview, even when no conflict was found.
REVIEW_LIMITATIONS = frozenset({
    'candidate_shared_ip_effects_not_verified', 'declaration_ownership_not_verified',
    'snapshot_authenticity_and_freshness_not_verified', 'snapshot_device_identity_not_verified',
    'route_order_and_packet_path_not_verified', 'backup_and_rollback_not_verified',
    'automatic_write_not_implemented',
})


def inspect(manifest, first, second):
    """Return blockers and counts, not authority to change or own a group."""
    if (not isinstance(manifest, dict) or set(manifest) != {'version', 'group', 'interface', 'entries'}
            or type(manifest['version']) is not int or manifest['version'] != 1
            or not isinstance(manifest['group'], str) or not NAME.fullmatch(manifest['group'])
            or not isinstance(manifest['interface'], str) or not NAME.fullmatch(manifest['interface'])
            or not isinstance(manifest['entries'], list) or len(manifest['entries']) > MAX_ENTRIES):
        raise ValueError('invalid managed group declaration')
    entries = [domain_name(name) for name in manifest['entries']]
    if entries != manifest['entries'] or len(set(entries)) != len(entries):
        raise ValueError('declared entries must be canonical and unique')
    old, current = normalize(first), normalize(second)
    blockers = []
    if snapshot_source(first) != 'rc' or snapshot_source(second) != 'rc':
        blockers.append('running_snapshot_sources_unverified')
    if not timestamps_ordered(first, second):
        blockers.append('snapshot_time_order_unverified')
    if old != current:
        blockers.append('configuration_changed_between_snapshots')
    group = current.get(manifest['group'])
    if group is None:
        blockers.append('declared_group_not_in_snapshot')
        missing, extra = len(entries), 0
    else:
        missing = len(set(entries) - group['entries'])
        extra = len(group['entries'] - set(entries))
        if missing or extra:
            blockers.append('declared_entries_differ')
        if group['excluded_entries']:
            blockers.append('group_has_exclusions_requiring_review')
        routes = [dict(route) for route in group['routes']]
        if len(routes) != 1 or routes[0].get('interface') != manifest['interface']:
            blockers.append('declared_interface_not_unique')
    other_entries = [name.lower().rstrip('.') for group_name, item in current.items() if group_name != manifest['group']
                     for name in item['entries'] | item['excluded_entries']]
    overlap_count = None
    ip_entry_count = None
    if len(other_entries) > MAX_OTHER_ENTRIES or len(entries) * len(other_entries) > MAX_OVERLAP_COMPARISONS:
        blockers.append('cross_group_review_limit_exceeded')
    else:
        ip_entry_count = 0
        for name in other_entries:
            try:
                ipaddress.ip_network(name, strict=False)
            except ValueError:
                continue
            ip_entry_count += 1
        if ip_entry_count:
            blockers.append('cross_group_ip_entries_not_checked')
        overlap_count = sum(1 for candidate in entries for name in other_entries
                            if candidate.endswith(name) or name.endswith(candidate))
        if overlap_count:
            blockers.append('cross_group_textual_overlap')
    blockers.extend(['declaration_ownership_not_verified', 'snapshot_authenticity_and_freshness_not_verified',
                     'snapshot_device_identity_not_verified',
                     'route_order_and_packet_path_not_verified', 'backup_and_rollback_not_verified',
                     'automatic_write_not_implemented'])
    return {'declaration_entries': len(entries), 'missing_entries': missing, 'extra_entries': extra,
            'cross_group_textual_overlaps': overlap_count,
            'cross_group_ip_entries': ip_entry_count,
            'snapshots_textually_equal': old == current, 'blockers': blockers,
            'network_changes': False, 'automatically_approved': False, 'ready_to_apply': False,
            'note': ('Read-only comparison of user-supplied files. A declaration does not prove ownership; '
                     'matching snapshots do not establish live state, route scope, backup or authorization.')}


def inspect_candidate(manifest, first, second, candidate):
    """Examine one proposed addition; never authorize or execute it."""
    name = domain_name(candidate)
    if name != candidate:
        raise ValueError('candidate must be canonical')
    base = inspect(manifest, first, second)
    groups = normalize(second)
    target = groups.get(manifest['group'])
    blockers = list(base['blockers'])
    if target is not None:
        if name in target['entries']:
            blockers.append('candidate_already_present')
        if len(target['entries']) + len(target['excluded_entries']) >= MAX_ENTRIES:
            blockers.append('assumed_group_capacity_reached')
    total = sum(len(item['entries']) + len(item['excluded_entries']) for item in groups.values())
    overlap_groups = None
    if total > MAX_OTHER_ENTRIES:
        blockers.append('candidate_overlap_review_limit_exceeded')
    else:
        overlaps = review_groups(groups, [name])['candidates'][0]['overlaps']
        overlap_groups = len(overlaps)
        if overlaps:
            blockers.append('candidate_textual_overlap_requires_review')
        if any(group['related_exclusions'] or group['possible_raw_suffix_exclusions'] for group in overlaps):
            blockers.append('candidate_exclusion_requires_review')
    if shared_platform_scope(name):
        blockers.append('candidate_shared_platform_requires_review')
    if gaming_platform_scope(name):
        blockers.append('candidate_game_scope_requires_review')
    blockers.append('candidate_shared_ip_effects_not_verified')
    return {'candidate_overlap_groups': overlap_groups, 'blockers': blockers,
            'network_changes': False, 'automatically_approved': False, 'ready_to_apply': False,
            'note': ('Offline text review of supplied snapshots only. Capacity, device identity, '
                     'actual DNS matching, route and shared IPs are not verified; no operation is authorized.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('declaration', type=Path)
    parser.add_argument('first_snapshot', type=Path)
    parser.add_argument('second_snapshot', type=Path)
    parser.add_argument('--candidate', help='optional canonical domain for offline candidate review')
    args = parser.parse_args()
    try:
        declaration = json.loads(read_bounded_file(args.declaration, 65536, require_stable=True).decode('utf-8-sig'))
        first, second = load_snapshot(args.first_snapshot), load_snapshot(args.second_snapshot)
        result = (inspect_candidate(declaration, first, second, args.candidate)
                  if args.candidate is not None else inspect(declaration, first, second))
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'Managed group inspection failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
