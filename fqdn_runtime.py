"""Find one address in Keenetic's runtime FQDN table without changing it."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re

from inventory_diff import read_bounded_file
from keenetic_inventory import MAX_RUNTIME_OUTPUT, read_command
from private_file import write_private_new

MAX_BYTES = MAX_RUNTIME_OUTPUT
NAME = re.compile(r'^[A-Za-z0-9_.-]{1,253}$')
MAX_MATCHES = 300


def find_address(text, address):
    target = ipaddress.ip_address(address)
    if not target.is_global or target.is_multicast:
        raise ValueError('destination must be a public address')
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BYTES:
        raise ValueError('runtime table exceeds limit')
    policy = group = domain = parent = None
    found, seen = [], set()
    malformed = 0
    saw_group = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith('policy-name:'):
            policy = line.partition(':')[2].strip()
            group = domain = parent = None
        elif line.startswith('group-name:'):
            group = line.partition(':')[2].strip()
            if not NAME.fullmatch(group):
                raise ValueError('invalid group in runtime table')
            saw_group = True
            domain = parent = None
        elif line == 'entry:':
            domain = parent = None
        elif line.startswith('fqdn:'):
            domain = line.partition(':')[2].strip().rstrip('.').lower()
        elif line.startswith('parent:'):
            parent = line.partition(':')[2].strip().rstrip('.').lower()
        elif line.startswith('address:'):
            value = line.partition(':')[2].strip()
            try:
                if ipaddress.ip_address(value) != target:
                    continue
            except ValueError:
                malformed += 1
                continue
            if (not group or not NAME.fullmatch(group) or not domain or not NAME.fullmatch(domain)
                    or (parent is not None and not NAME.fullmatch(parent))
                    or (policy and not NAME.fullmatch(policy))):
                malformed += 1
                continue
            key = (policy, group, domain, parent)
            if key not in seen:
                seen.add(key)
                if len(seen) > 100000:
                    raise ValueError('too many runtime matches')
                if len(found) < MAX_MATCHES:
                    found.append({'policy': policy, 'group': group, 'domain': domain, 'parent': parent})
    if not saw_group:
        raise ValueError('runtime table contains no recognizable group')
    return {'created_at': datetime.now(timezone.utc).isoformat(), 'target_address': str(target), 'matches': found,
            'total_matches': len(seen), 'matches_truncated': len(seen) > len(found),
            'malformed_matching_or_address_lines': malformed, 'network_changes': False,
            'note': ('Runtime table is a point-in-time hint and can contain cached entries. '
                     'Missing matches do not rule out shared addresses. Actual routing and service identity are not verified.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--address', required=True, help='one explicit IPv4 or IPv6 destination')
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--input', type=Path, help='saved runtime table, potentially containing private domains')
    source.add_argument('--live', action='store_true', help='read Keenetic runtime FQDN table once')
    parser.add_argument('--out', type=Path, help='optional new private result file')
    args = parser.parse_args()
    try:
        if args.out is not None and os.path.lexists(args.out):
            raise ValueError('output file already exists')
        text = (read_command('show object-group fqdn') if args.live else
                read_bounded_file(args.input, MAX_BYTES, require_stable=True).decode('utf-8-sig'))
        output = json.dumps(find_address(text, args.address), ensure_ascii=False, indent=2) + '\n'
        if args.out is None:
            print(output, end='')
        else:
            write_private_new(args.out, output)
            print('Local runtime summary saved; no router settings changed.')
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Runtime FQDN review failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
