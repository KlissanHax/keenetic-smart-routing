"""Read configured Keenetic DNS routes without modifying them.

Output is local and can contain private domain names. It is not proof of the
actual route of a connection: policies, DNS, IPv6 and shared IPs also matter.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import threading

from domain_policy import excluded_from_vpn
from inventory_diff import dns_configuration_revision, normalize
from private_file import write_private_new

MAX_OUTPUT = 2 * 1024 * 1024
MAX_RUNTIME_OUTPUT = 8 * 1024 * 1024
BLOCK = re.compile(r'^config, name = ([a-z-]+)(?:, final = yes)?:\s*$')
FIELD = re.compile(r'^([a-z-]+):\s*(.*?)\s*$')
NAME = re.compile(r'^[A-Za-z0-9_.-]{1,253}$')


def read_command(command):
    """Run one fixed read-only command; bound time and captured output."""
    if command not in ('show sc object-group fqdn', 'show sc dns-proxy route',
                       'show rc object-group fqdn', 'show rc dns-proxy route', 'show object-group fqdn'):
        raise ValueError('unsupported command')
    limit = MAX_RUNTIME_OUTPUT if command == 'show object-group fqdn' else MAX_OUTPUT
    proc = subprocess.Popen(['/bin/ndmc', '-c', command], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    parts = []
    overflow = []

    def collect():
        size = 0
        while True:
            chunk = proc.stdout.read(8192)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                overflow.append(True)
                proc.kill()
                break
            parts.append(chunk)

    thread = threading.Thread(target=collect, daemon=True)
    thread.start()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        thread.join(timeout=2)
        raise ValueError('router command timed out')
    thread.join(timeout=2)
    if thread.is_alive() or overflow or proc.returncode:
        raise ValueError('router command failed or output exceeded limit')
    return b''.join(parts).decode('utf-8', errors='strict').replace('\x1b[K', '')


def blocks(text):
    current = None
    result = []
    last_address = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            last_address = False
            continue
        match = BLOCK.fullmatch(line)
        if match:
            current = [match.group(1), {}]
            result.append(current)
            last_address = False
            continue
        match = FIELD.fullmatch(line)
        # ndmc wraps long address values to a more deeply indented line.
        if not match and last_address and len(raw) - len(raw.lstrip()) >= 27 and NAME.fullmatch(line):
            current[1]['address'] += line
            continue
        if not match or current is None or match.group(1) in current[1]:
            raise ValueError('unrecognized router output')
        current[1][match.group(1)] = match.group(2)
        last_address = match.group(1) == 'address'
    return result


def inventory(groups_text, routes_text, source='sc'):
    if source not in ('sc', 'rc'):
        raise ValueError('unsupported configuration source')
    # An empty reply can also mean an unsupported command or insufficient access.
    if not groups_text.strip() or not routes_text.strip():
        raise ValueError('empty router output; configuration cannot be verified')
    groups = {}
    current = None
    for kind, fields in blocks(groups_text):
        if kind == 'fqdn' and set(fields) == {'name'}:
            name = fields['name']
            if not NAME.fullmatch(name) or name in groups:
                raise ValueError('invalid or duplicate group')
            current = {'name': name, 'entries': [], 'excluded_entries': [], 'routes': []}
            groups[name] = current
        elif kind == 'description' and current is not None and set(fields) == {'description'}:
            continue
        elif kind in ('include', 'exclude') and current is not None and set(fields) == {'address'}:
            domain = fields['address'].rstrip('.').lower()
            if not NAME.fullmatch(domain):
                raise ValueError('invalid domain entry')
            current['entries' if kind == 'include' else 'excluded_entries'].append(domain)
        else:
            raise ValueError('unrecognized group configuration')
    for kind, fields in blocks(routes_text):
        if kind != 'route' or not {'group', 'interface'} <= fields.keys() or not set(fields) <= {'group', 'interface', 'auto', 'index', 'comment', 'reject', 'policy'}:
            raise ValueError('unrecognized route configuration')
        if fields['group'] not in groups or not NAME.fullmatch(fields['interface']):
            raise ValueError('route references unknown group or interface')
        groups[fields['group']]['routes'].append({k: fields[k] for k in ('interface', 'policy', 'auto', 'reject') if k in fields})
    return {'created_at': datetime.now(timezone.utc).isoformat(),
            'groups': [{**group, 'ru_entries': [d for d in group['entries'] if excluded_from_vpn(d)]}
                       for group in groups.values()],
            'scope': ('show ' + source + ' DNS configuration only; effective traffic path is not verified; '
                      'source semantics and snapshot consistency require verification'),
            'source_commands': ['show ' + source + ' object-group fqdn', 'show ' + source + ' dns-proxy route'],
            'live_state_verified': False,
            'network_changes': False}


def stable_inventory(read=read_command, source='sc'):
    """Require two equal parsed snapshots; this is not an atomic read."""
    if source not in ('sc', 'rc'):
        raise ValueError('unsupported configuration source')
    groups, routes = 'show ' + source + ' object-group fqdn', 'show ' + source + ' dns-proxy route'
    first = inventory(read(groups), read(routes), source)
    second = inventory(read(groups), read(routes), source)
    if normalize(first) != normalize(second):
        raise ValueError('DNS list configuration changed during read; retry')
    second['stability_check'] = 'two_equal_reads_not_atomic'
    second['dns_configuration_revision'] = dns_configuration_revision(second)
    return second


def compare_saved_running(read=read_command):
    """Compare only parsed DNS lists and routes; never return private names."""
    saved = stable_inventory(read, 'sc')
    running = stable_inventory(read, 'rc')
    return {'saved_and_running_dns_match': normalize(saved) == normalize(running),
            'saved_group_count': len(saved['groups']), 'running_group_count': len(running['groups']),
            'network_changes': False, 'live_state_verified': False, 'actual_route_verified': False,
            'route_order_verified': False, 'descriptions_and_indices_verified': False,
            'note': ('Each source is read twice, sequentially, not atomically. Comparison covers parsed DNS lists '
                     'and selected DNS route fields only, ignoring order, indices, comments and descriptions; '
                     'it does not verify firmware source semantics, other configuration, '
                     'active packet routes or safety of applying changes.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--summary', action='store_true', help='show counts only, without private names')
    parser.add_argument('--verify-stable', action='store_true', help='require two matching reads; not an atomic snapshot')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--running', action='store_true', help='read show rc rather than show sc')
    mode.add_argument('--compare-saved-running', action='store_true', help='compare only DNS lists and DNS routes')
    parser.add_argument('--out', type=Path, help='optional new local report, never overwritten')
    args = parser.parse_args()
    try:
        if args.out is not None and os.path.lexists(args.out):
            raise FileExistsError('output already exists')
        if args.compare_saved_running:
            data = compare_saved_running()
        else:
            source = 'rc' if args.running else 'sc'
            data = (stable_inventory(source=source) if args.verify_stable else
                    inventory(read_command('show ' + source + ' object-group fqdn'),
                              read_command('show ' + source + ' dns-proxy route'), source))
            if args.summary:
                data['groups'] = [{'entry_count': len(g['entries']), 'ru_count': len(g['ru_entries']),
                                   'route_count': len(g['routes'])} for g in data['groups']]
        output = json.dumps(data, ensure_ascii=False, indent=2) + '\n'
        if args.out is None:
            print(output, end='')
        else:
            write_private_new(args.out, output)
            print('Local inventory saved; no router settings changed.')
    except (OSError, UnicodeError, ValueError) as exc:
        parser.exit(1, 'Inventory failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
