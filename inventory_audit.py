"""Audit textual risks in a saved Keenetic inventory; never access the network."""
import argparse
import json
from collections import defaultdict
from pathlib import Path

from domain_policy import excluded_from_vpn, shared_platform_scope
from inventory_diff import load_snapshot, normalize

MAX_FINDINGS = 1000


def audit_groups(groups):
    index = defaultdict(set)
    for group_name, group in groups.items():
        for entry in group['entries']:
            index[entry].add(group_name)
    output = {'ru_entries': [], 'shared_platform_entries': [], 'duplicates': [], 'parent_child': [],
              'exclusion_interactions': []}
    truncated = False

    def add(category, item):
        nonlocal truncated
        if sum(map(len, output.values())) < MAX_FINDINGS:
            output[category].append(item)
        else:
            truncated = True

    for entry in sorted(index):
        names = sorted(index[entry])
        if excluded_from_vpn(entry):
            add('ru_entries', {'entry': entry, 'groups': names})
        shared = shared_platform_scope(entry)
        if shared:
            add('shared_platform_entries', {'entry': entry, 'groups': names, **shared})
        if len(names) > 1:
            add('duplicates', {'entry': entry, 'groups': names})
        labels = entry.split('.')
        for offset in range(1, len(labels) - 1):
            parent = '.'.join(labels[offset:])
            if parent in index:
                add('parent_child', {'parent': parent, 'child': entry,
                                     'parent_groups': sorted(index[parent]), 'child_groups': names})
    for group_name, group in sorted(groups.items()):
        includes, excludes = group['entries'], group['excluded_entries']
        for entry in sorted(includes):
            labels = entry.split('.')
            for offset in range(0, len(labels) - 1):
                exclusion = '.'.join(labels[offset:])
                if exclusion in excludes:
                    add('exclusion_interactions', {'group': group_name, 'include': entry,
                                                   'exclude': exclusion})
        for exclusion in sorted(excludes):
            labels = exclusion.split('.')
            for offset in range(1, len(labels) - 1):
                entry = '.'.join(labels[offset:])
                if entry in includes:
                    add('exclusion_interactions', {'group': group_name, 'include': entry,
                                                   'exclude': exclusion})
    return {'findings': output, 'truncated': truncated, 'network_changes': False,
            'scope': ('Textual examples from a saved snapshot, not proof of actual DNS matching, '
                      'VPN route, shared IP, or conflict. Shared platform list is incomplete.')}


def audit(snapshot):
    return audit_groups(normalize(snapshot))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('--details', action='store_true', help='show private domain and group names')
    args = parser.parse_args()
    try:
        result = audit(load_snapshot(args.snapshot))
        if not args.details:
            result['findings'] = {key: len(value) for key, value in result['findings'].items()}
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Inventory audit failed: %s\n' % exc)


if __name__ == '__main__':
    main()
