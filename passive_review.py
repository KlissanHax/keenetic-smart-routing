"""Prepare a private manual-review queue from explicitly selected passive DNS errors."""
import argparse
import json
from pathlib import Path

from export_selection import MAX_QUEUE_BYTES, domain_name
from inventory_diff import read_bounded_file
from private_file import write_private_new


def passive_choices(queue):
    """Eligible unverified passive DNS names for explicit, manual preview only."""
    if not isinstance(queue, dict) or not isinstance(queue.get('passive_dns_observations', []), list):
        raise ValueError('invalid passive observations')
    observations = queue.get('passive_dns_observations', [])
    if len(observations) > 1000:
        raise ValueError('too many passive observations')
    found = {}
    for item in observations:
        if not isinstance(item, dict) or not isinstance(item.get('replies'), dict):
            continue
        try:
            name = domain_name(item.get('domain'))
        except ValueError:
            continue
        if name != item.get('domain'):
            continue
        signals = []
        matched = item.get('matched_queries', {})
        if not isinstance(matched, dict):
            continue
        for label in ('A NXDOMAIN', 'AAAA NXDOMAIN', 'A SERVFAIL', 'AAAA SERVFAIL'):
            count = item['replies'].get(label)
            if isinstance(count, int) and not isinstance(count, bool) and 0 < count <= 5000:
                detail = label + ': ' + str(count)
                observed = matched.get(label)
                if isinstance(observed, int) and not isinstance(observed, bool) and 0 < observed <= count:
                    detail += ' (сопоставлено: ' + str(observed) + ')'
                signals.append(detail)
        if signals:
            found[name] = ', '.join(signals)
    return found


def prepare(queue, names):
    if not isinstance(names, list) or not 1 <= len(names) <= 3:
        raise ValueError('select one to three names explicitly')
    available = passive_choices(queue)
    selected = [domain_name(name) for name in names]
    if len(set(selected)) != len(selected) or any(name not in available for name in selected):
        raise ValueError('duplicate or unavailable passive name')
    return {'candidates': [{'domain': name, 'decision': 'manual_review_only',
                            'source': 'explicit_passive_selection',
                            'passive_signal': available[name]} for name in selected],
            'network_changes': False, 'automatically_approved': False,
            'note': 'Unverified passive errors; no network check or route change has been performed.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('queue', type=Path)
    parser.add_argument('domains', nargs='+')
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    try:
        queue = json.loads(read_bounded_file(args.queue, MAX_QUEUE_BYTES).decode('utf-8-sig'))
        result = prepare(queue, args.domains)
        write_private_new(args.out, json.dumps(result, ensure_ascii=False, indent=2) + '\n')
        print('Private local queue created; no network checks or route changes.')
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Passive selection failed: %s\n' % exc)


if __name__ == '__main__':
    main()
