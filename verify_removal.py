"""Compare saved snapshots after one hypothetical removal; never change settings."""
import argparse
import json
from pathlib import Path
import re

from inventory_diff import compare, load_snapshot, normalize
from verify_import import snapshot_source, timestamps_ordered


def canonical_name(value):
    """Allow .ru here: verifying removal is not a VPN proposal or addition."""
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or value != value.lower():
        raise ValueError('invalid domain')
    labels = value.split('.')
    if len(labels) < 2 or labels[-1].isdigit() or any(
            not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
        raise ValueError('invalid domain')
    return value


def verify(before, after, group, domain):
    domain = canonical_name(domain)
    old, current = normalize(before), normalize(after)
    if not isinstance(group, str) or group not in old or domain not in old[group]['entries']:
        raise ValueError('exact entry is absent in baseline')
    source = snapshot_source(before)
    sources_match = source in ('rc', 'sc') and source == snapshot_source(after)
    times_ordered = timestamps_ordered(before, after)
    expected = {name: {key: set(value) for key, value in item.items()} for name, item in old.items()}
    expected[group]['entries'].remove(domain)
    expected_change = expected == current
    no_change = old == current
    return {'expected_single_removal_in_saved_text': expected_change,
            'no_text_change_observed': no_change,
            'snapshot_sources_match': sources_match,
            'snapshot_timestamps_ordered': times_ordered,
            'historical_match_for_manual_review': expected_change and sources_match and times_ordered,
            'network_changes': False, 'automatically_approved': False,
            'actual_route_verified': False, 'live_state_verified': False,
            'automatic_rollback_allowed': False,
            'note': ('User-supplied snapshots only. Source, clock, device identity, route order, shared IPs '
                     'and live state are not independently verified. No removal or rollback is performed.')}


def detect_one(before, after):
    """Find one exact textual removal or report that the snapshots are ambiguous."""
    changes = compare(before, after)['changes']
    if len(changes) != 1:
        return {'state': 'not_one_removal', 'network_changes': False}
    change = changes[0]
    if (change['group_added'] or change['group_removed'] or len(change['entries_removed']) != 1
            or any(change[key] for key in ('entries_added', 'excluded_entries_added', 'excluded_entries_removed',
                                            'routes_added', 'routes_removed'))):
        return {'state': 'not_one_removal', 'network_changes': False}
    domain = change['entries_removed'][0]
    try:
        result = verify(before, after, change['group'], domain)
    except ValueError:
        return {'state': 'unrecognized_entry', 'network_changes': False}
    return {'state': 'single_removal_in_saved_text', 'group': change['group'], 'domain': domain,
            'verification': result, 'network_changes': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--group', required=True)
    parser.add_argument('--domain', required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(load_snapshot(args.before), load_snapshot(args.after), args.group, args.domain),
                         ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'Removal verification failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
