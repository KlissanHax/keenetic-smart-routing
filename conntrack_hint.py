"""Summarize selected IPv4 conntrack entries without collecting payloads or changing settings."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re

from inventory_diff import read_bounded_file

MAX_BYTES = 5 * 1024 * 1024
LABEL = re.compile(r'^[A-Za-z0-9_.-]{1,15}$')
FIELD = re.compile(r'\b(src|dst|bytes)=([^\s]+)')


def ipv4(value):
    ip = ipaddress.ip_address(value)
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast:
        raise ValueError('expected a usable IPv4 address')
    return str(ip)


def summarize(lines, client, destination, interface_addresses):
    client, destination = ipv4(client), ipv4(destination)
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
    counts = {label: {'flows': 0, 'reply_bytes_lifetime': 0} for label in addresses}
    unmatched, ambiguous, malformed = 0, 0, 0
    for line in lines:
        if not isinstance(line, str) or len(line) > 8192:
            malformed += 1
            continue
        fields = FIELD.findall(line)
        sources = [v for k, v in fields if k == 'src']
        targets = [v for k, v in fields if k == 'dst']
        if len(sources) < 2 or len(targets) < 2 or sources[0] != client or targets[0] != destination:
            continue
        try:
            reply_source, translated = ipv4(sources[1]), ipv4(targets[1])
            byte_values = [v for k, v in fields if k == 'bytes']
            if reply_source != destination or len(byte_values) < 2 or not byte_values[1].isdigit():
                raise ValueError('incomplete conntrack reply')
            reply_bytes = int(byte_values[1])
            if reply_bytes > 2**64 - 1:
                raise ValueError('invalid counter')
        except ValueError:
            malformed += 1
            continue
        labels = [label for label, address in addresses.items() if address == translated]
        if len(labels) == 1:
            counts[labels[0]]['flows'] += 1
            counts[labels[0]]['reply_bytes_lifetime'] += reply_bytes
        elif labels:
            ambiguous += 1
        else:
            unmatched += 1
    return {'created_at': datetime.now(timezone.utc).isoformat(),
            'matched_by_translation': counts, 'unmatched_flows': unmatched,
            'ambiguous_flows': ambiguous, 'malformed_entries': malformed,
            'network_changes': False, 'actual_egress_verified': False, 'snapshot_time_verified': False,
            'note': ('Creation time is not proof of snapshot freshness. NAT address matching is only a hint, not proof of egress or service identity. '
                     'Malformed entries include any oversized lines. Counters are per-flow lifetime totals, not speed. Missing flows may be offloaded, '
                     'expired, IPv6, untranslated, or absent from the snapshot. No packets or payloads are captured.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--conntrack', type=Path, default=Path('/proc/net/nf_conntrack'))
    parser.add_argument('--client', required=True)
    parser.add_argument('--destination', required=True)
    parser.add_argument('--interface-ip', action='append', required=True, metavar='LABEL=IP')
    args = parser.parse_args()
    try:
        pairs = [value.split('=', 1) for value in args.interface_ip]
        if any(len(pair) != 2 for pair in pairs) or len(dict(pairs)) != len(pairs):
            raise ValueError('invalid or duplicate interface labels')
        raw = read_bounded_file(args.conntrack, MAX_BYTES).decode('utf-8', errors='strict')
        print(json.dumps(summarize(raw.splitlines(), args.client, args.destination, dict(pairs)), indent=2))
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        parser.exit(1, 'Conntrack summary failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
