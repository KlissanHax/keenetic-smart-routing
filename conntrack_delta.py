"""Compare two explicitly captured conntrack snapshots without retaining addresses."""
import argparse
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import time

from conntrack_hint import ipv4, LABEL
from inventory_diff import read_bounded_file
from private_file import write_private_new

FIELD = re.compile(r'\b(src|dst|sport|dport|bytes)=([^\s]+)')
MAX_BYTES = 16 * 1024 * 1024
MAX_LINES = 100000


def collect(lines, client, interface_addresses):
    client = ipv4(client)
    if not isinstance(interface_addresses, dict) or not 1 <= len(interface_addresses) <= 8:
        raise ValueError('supply one to eight interface addresses')
    addresses = {}
    for label, address in interface_addresses.items():
        if not isinstance(label, str) or not LABEL.fullmatch(label):
            raise ValueError('invalid interface label')
        try:
            ipaddress.ip_address(label)
        except ValueError:
            pass
        else:
            raise ValueError('interface label cannot be an IP address')
        addresses[label] = ipv4(address)
    if len(set(addresses.values())) != len(addresses):
        raise ValueError('interface addresses must be distinct')
    flows, duplicates, malformed = {}, set(), 0
    for number, line in enumerate(lines):
        if number >= MAX_LINES:
            raise ValueError('snapshot exceeds line limit')
        if not isinstance(line, str) or len(line) > 8192:
            malformed += 1
            continue
        fields = FIELD.findall(line)
        values = {key: [value for field, value in fields if field == key]
                  for key in ('src', 'dst', 'sport', 'dport', 'bytes')}
        if not values['src'] or values['src'][0] != client:
            continue
        try:
            parts = line.split()
            protocol = parts[2] if parts and parts[0] == 'ipv4' else parts[0]
            if protocol not in ('tcp', 'udp') or any(len(values[key]) != 2 for key in values):
                raise ValueError('unsupported flow')
            source, reply_source = map(ipv4, values['src'])
            destination, translated = map(ipv4, values['dst'])
            ports = [int(value) for key in ('sport', 'dport') for value in values[key]]
            if (source != client or reply_source != destination or any(not 1 <= port <= 65535 for port in ports)
                    or not values['bytes'][1].isdigit()):
                raise ValueError('invalid flow')
            amount = int(values['bytes'][1])
            if amount > 2**64 - 1:
                raise ValueError('invalid counter')
            labels = [label for label, address in addresses.items() if address == translated]
            label = labels[0] if labels else None
            key = (protocol, source, destination, *ports, translated)
            if key in flows or key in duplicates:
                flows.pop(key, None)
                duplicates.add(key)
                raise ValueError('duplicate flow')
            flows[key] = (label, amount)
        except (ValueError, IndexError, TypeError):
            malformed += 1
    return flows, malformed


def compare(first, second, client, interface_addresses, seconds):
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or not 0 < seconds <= 600:
        raise ValueError('interval must be positive and at most 600 seconds')
    before, first_bad = collect(first, client, interface_addresses)
    after, second_bad = collect(second, client, interface_addresses)
    totals = {label: 0 for label in interface_addresses}
    matched_flows = {label: 0 for label in interface_addresses}
    decreases, unclassified = 0, 0
    for key in before.keys() & after.keys():
        label, old = before[key]
        _, new = after[key]
        if new < old:
            decreases += 1
        elif label is None:
            unclassified += 1
        else:
            totals[label] += new - old
            matched_flows[label] += 1
    return {'interval_seconds_supplied': seconds,
            'matched_reply_bytes': totals,
            'matched_flows': matched_flows,
            'matched_reply_bits_per_second': {label: round(value * 8 / seconds) for label, value in totals.items()},
            'new_flows': len(after.keys() - before.keys()), 'ended_flows': len(before.keys() - after.keys()),
            'counter_decreases': decreases, 'unclassified_matched_flows': unclassified,
            'malformed_lines': [first_bad, second_bad], 'network_changes': False,
            'note': ('Only flows present in both snapshots are counted. The supplied interval, '
                     'actual egress and service identity are not verified; offload, new or ended flows '
                     'can make the rate incomplete. No addresses or packet payloads are returned.')}


def sample_live(client, interface_addresses, seconds, *, path=Path('/proc/net/nf_conntrack'),
                clock=time.monotonic, sleep=time.sleep):
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or not 1 <= seconds <= 60:
        raise ValueError('live interval must be between 1 and 60 seconds')
    # Validate labels before reading any connection data.
    collect([], client, interface_addresses)
    first = read_bounded_file(path, MAX_BYTES).decode('utf-8').splitlines()
    started = clock()
    sleep(seconds)
    second = read_bounded_file(path, MAX_BYTES).decode('utf-8').splitlines()
    elapsed = clock() - started
    result = compare(first, second, client, interface_addresses, elapsed)
    result['interval_source'] = 'monotonic_clock_between_reads'
    result['note'] += ' The two snapshots were read sequentially in memory; read duration and offload affect the estimate.'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path, nargs='?')
    parser.add_argument('second', type=Path, nargs='?')
    parser.add_argument('--client', required=True)
    parser.add_argument('--interface-ip', action='append', required=True, metavar='LABEL=IP')
    parser.add_argument('--seconds', required=True, type=float)
    parser.add_argument('--live', action='store_true', help='read two live snapshots into memory, without saving them')
    parser.add_argument('--out', type=Path, help='new private summary file for the dashboard')
    args = parser.parse_args()
    try:
        if args.out is not None and os.path.lexists(args.out):
            raise ValueError('output file already exists')
        pairs = [value.split('=', 1) for value in args.interface_ip]
        if any(len(pair) != 2 for pair in pairs) or len(dict(pairs)) != len(pairs):
            raise ValueError('invalid interface labels')
        if args.live:
            if args.first is not None or args.second is not None:
                raise ValueError('live sampling cannot use saved snapshots')
            result = sample_live(args.client, dict(pairs), args.seconds)
        else:
            if args.first is None or args.second is None:
                raise ValueError('two saved snapshots are required')
            snapshots = [read_bounded_file(path, MAX_BYTES, require_stable=True).decode('utf-8').splitlines()
                         for path in (args.first, args.second)]
            result = compare(*snapshots, args.client, dict(pairs), args.seconds)
        output = json.dumps(result, indent=2) + '\n'
        if args.out:
            write_private_new(args.out, output)
            print('Local summary saved; no router settings changed.')
        else:
            print(output, end='')
    except (OSError, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        parser.exit(1, 'Conntrack comparison failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
