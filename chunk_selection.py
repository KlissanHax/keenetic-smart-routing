"""Split explicitly selected review domains into bounded manual-import chunks."""
import argparse
import json
from pathlib import Path

from export_selection import MAX_QUEUE_BYTES, domain_name, make_selection
from inventory_diff import read_bounded_file

MAX_SELECTION = 3000
MAX_CHUNK = 300


def chunks(queue, names, size=MAX_CHUNK):
    if not isinstance(names, list) or not 1 <= len(names) <= MAX_SELECTION:
        raise ValueError('select between 1 and 3000 domains')
    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= MAX_CHUNK:
        raise ValueError('chunk size must be from 1 to 300')
    normalized = [domain_name(name) for name in names]
    unique = list(dict.fromkeys(normalized))
    # Validate all candidates before returning any chunk. make_selection also
    # rejects demo data, unselected names and .ru names.
    parts = []
    for offset in range(0, len(unique), size):
        parts.append(make_selection(queue, unique[offset:offset + size]))
    return {'parts': parts, 'total_domains': len(unique), 'chunk_size': size,
            'network_changes': False, 'automatically_approved': False,
            'note': ('Manual text preparation only. Router capacity, matching rules, '
                     'actual routes and shared IPs are not verified; nothing is imported.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('queue', type=Path)
    parser.add_argument('domains', nargs='*')
    parser.add_argument('--names-file', type=Path, help='local UTF-8 file with one explicitly selected domain per line')
    parser.add_argument('--size', type=int, default=MAX_CHUNK)
    parser.add_argument('--part', type=int, help='print just this 1-based part as domain lines')
    args = parser.parse_args()
    try:
        if bool(args.domains) == bool(args.names_file):
            raise ValueError('supply domains or a names file, but not both')
        names = (read_bounded_file(args.names_file, 1024 * 1024).decode('utf-8-sig').splitlines()
                 if args.names_file else args.domains)
        queue = json.loads(read_bounded_file(args.queue, MAX_QUEUE_BYTES).decode('utf-8-sig'))
        result = chunks(queue, names, args.size)
        if args.part is None:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            if not 1 <= args.part <= len(result['parts']):
                raise ValueError('part number out of range')
            print('\n'.join(result['parts'][args.part - 1]))
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Chunk preparation failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
