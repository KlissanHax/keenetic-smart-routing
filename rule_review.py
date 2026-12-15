"""Review apparent domain-list overlap from a saved snapshot, without changes."""
import argparse
from bisect import bisect_left
from collections import Counter
import json
from pathlib import Path

from export_selection import domain_name
from inventory_diff import load_snapshot, normalize


def at_or_below(name, parent):
    return name == parent or name.endswith('.' + parent)


class CoverageIndex:
    """Check all saved groups without copying names of unrelated entries to a report."""
    def __init__(self, groups):
        self.includes = Counter(name for group in groups.values() for name in group['entries'])
        self.excludes = {name for group in groups.values() for name in group['excluded_entries']}
        self.children = sorted(name[::-1] for name in self.includes)
        self.exceptions = sorted(name[::-1] for name in self.excludes)

    @staticmethod
    def _below(index, name):
        prefix = name[::-1] + '.'
        pos = bisect_left(index, prefix)
        return pos < len(index) and index[pos].startswith(prefix)

    def warnings(self, name):
        labels = name.split('.')
        parents = ['.'.join(labels[i:]) for i in range(1, len(labels))]
        notes = []
        if self.includes[name] > 1:
            notes.append('Домен есть в нескольких списках. Удаление одной записи может не изменить маршрут.')
        if any(parent in self.includes for parent in parents):
            notes.append('В списках есть более общее правило. Оно может по-прежнему направлять домен через VPN.')
        if self._below(self.children, name):
            notes.append('Для отдельных поддоменов есть свои правила.')
        if (name in self.excludes or any(parent in self.excludes for parent in parents)
                or self._below(self.exceptions, name)):
            notes.append('Есть связанное исключение. Проверьте его перед изменением списка.')
        return notes


def review(snapshot, names):
    return review_groups(normalize(snapshot), names)


def review_groups(groups, names):
    """Review a previously normalized snapshot without network access."""
    if not isinstance(names, list) or not 1 <= len(names) <= 30:
        raise ValueError('select between 1 and 30 domains')
    selected = [domain_name(name) for name in names]
    if len(set(selected)) != len(selected):
        raise ValueError('duplicate candidate')
    findings = []
    for candidate in selected:
        overlaps = []
        for name, group in sorted(groups.items()):
            parents = sorted(entry for entry in group['entries'] if at_or_below(candidate, entry))
            children = sorted(entry for entry in group['entries'] if entry != candidate and at_or_below(entry, candidate))
            excluded = sorted(entry for entry in group['excluded_entries']
                              if at_or_below(candidate, entry) or at_or_below(entry, candidate))
            raw_suffix = sorted(entry for entry in group['entries']
                                if ((candidate.endswith(entry) and not at_or_below(candidate, entry))
                                    or (entry.endswith(candidate) and not at_or_below(entry, candidate))))
            raw_excluded = sorted(entry for entry in group['excluded_entries']
                                  if ((candidate.endswith(entry) and not at_or_below(candidate, entry))
                                      or (entry.endswith(candidate) and not at_or_below(entry, candidate))))
            if parents or children or excluded or raw_suffix or raw_excluded:
                overlaps.append({'group': name, 'configured_parents': parents,
                                 'configured_children': children, 'related_exclusions': excluded,
                                 'possible_raw_suffix_collisions': raw_suffix,
                                 'possible_raw_suffix_exclusions': raw_excluded,
                                 'routes': [dict(route) for route in sorted(group['routes'])]})
        findings.append({'candidate': candidate, 'overlaps': overlaps})
    return {'candidates': findings, 'network_changes': False,
            'scope': 'textual suffix overlap, including possible matches without a label boundary, in a saved configuration only; '
                     'not proof of actual DNS matching, route, or safe scope'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('domains', nargs='+')
    args = parser.parse_args()
    try:
        print(json.dumps(review(load_snapshot(args.snapshot), args.domains), ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError) as exc:
        parser.exit(1, 'Review failed: %s\n' % exc)


if __name__ == '__main__':
    main()
