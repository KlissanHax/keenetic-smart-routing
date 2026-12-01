"""Preview explicitly selected review entries against a saved router snapshot."""
import argparse
import json
from pathlib import Path

from export_selection import make_selection
from inventory_diff import load_snapshot
from rule_review import review

MAX_QUEUE_BYTES = 5 * 1024 * 1024


def preview(queue, snapshot, names):
    selected = make_selection(queue, names)
    if len(selected) > 30:
        raise ValueError('at most 30 candidates per preview')
    overlaps = review(snapshot, selected)
    created = snapshot.get('created_at')
    if not isinstance(created, str) or len(created) > 40:
        raise ValueError('snapshot timestamp missing or invalid')
    return {'snapshot_created_at': created, 'candidates': overlaps['candidates'],
            'network_changes': False, 'automatically_approved': False,
            'note': ('Only textual overlaps in a saved, unverified snapshot. Shared IPs, actual route, '
                     'list capacity, device policy, suffix semantics and site contents are not verified.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('queue', type=Path)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('domains', nargs='+')
    args = parser.parse_args()
    try:
        with args.queue.open('rb') as source:
            raw = source.read(MAX_QUEUE_BYTES + 1)
        if len(raw) > MAX_QUEUE_BYTES:
            raise ValueError('queue too large')
        queue = json.loads(raw.decode('utf-8-sig'))
        print(json.dumps(preview(queue, load_snapshot(args.snapshot), args.domains), ensure_ascii=False, indent=2))
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Selection preview failed: %s\n' % exc)


if __name__ == '__main__':
    main()
