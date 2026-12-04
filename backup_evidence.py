"""Compare two local configuration backup files without exposing contents."""
import argparse
import hashlib
import json
from pathlib import Path

from inventory_diff import read_bounded_file

MAX_BACKUP_BYTES = 2 * 1024 * 1024


def compare_files(first, second):
    """Check only byte equality, not backup validity or restore capability."""
    left = read_bounded_file(first, MAX_BACKUP_BYTES, require_stable=True)
    right = read_bounded_file(second, MAX_BACKUP_BYTES, require_stable=True)
    if not left or not right:
        raise ValueError('empty backup file')
    return {'same_bytes': hashlib.sha256(left).digest() == hashlib.sha256(right).digest(),
            'first_bytes': len(left), 'second_bytes': len(right),
            'network_changes': False, 'backup_origin_verified': False,
            'backup_complete_verified': False, 'restore_tested': False, 'ready_to_apply': False,
            'note': ('Local file comparison only. Matching bytes do not prove separate copies, origin, '
                     'authenticity, completeness, firmware compatibility or successful restoration. '
                     'No file contents, paths or hashes are included; router settings were not read or changed.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(compare_files(args.first, args.second), ensure_ascii=False, indent=2))
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(1, 'Backup comparison failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
