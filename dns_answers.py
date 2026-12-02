"""Compare explicitly requested DNS answers; no settings are changed."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import re
import secrets
import socket
import struct

from export_selection import domain_name
from dns_compare import question

MAX_RECORDS = 128


def read_name(data, offset):
    labels, visited = [], set()
    cursor, after = offset, None
    while True:
        if cursor >= len(data) or cursor in visited or len(visited) >= 128:
            raise ValueError('invalid DNS name')
        visited.add(cursor)
        size = data[cursor]
        if size & 0xc0 == 0xc0:
            if cursor + 1 >= len(data):
                raise ValueError('truncated DNS pointer')
            pointer = ((size & 0x3f) << 8) | data[cursor + 1]
            if pointer >= len(data):
                raise ValueError('invalid DNS pointer')
            if after is None:
                after = cursor + 2
            cursor = pointer
            continue
        if size & 0xc0:
            raise ValueError('unsupported DNS label')
        cursor += 1
        if size == 0:
            if after is None:
                after = cursor
            break
        if size > 63 or cursor + size > len(data):
            raise ValueError('invalid DNS label')
        try:
            label = data[cursor:cursor + size].decode('ascii').lower()
        except UnicodeError as exc:
            raise ValueError('non-ASCII DNS label') from exc
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label):
            raise ValueError('unsupported DNS label')
        labels.append(label)
        if len('.'.join(labels)) > 253:
            raise ValueError('DNS name too long')
        cursor += size
    return '.'.join(labels), after


def parse_response(data, name, ident, qtype=1):
    if qtype not in (1, 28):
        raise ValueError('unsupported DNS question type')
    # recv() cannot distinguish a full 4096-byte datagram from one cut off
    # at that limit, so do not present either as a complete answer.
    if len(data) < 12 or len(data) >= 4096:
        raise ValueError('short or possibly truncated DNS response')
    response_id, flags, qd, an, _, _ = struct.unpack('!HHHHHH', data[:12])
    if response_id != ident or not flags & 0x8000 or flags & 0x7800 or qd != 1 or an > MAX_RECORDS:
        raise ValueError('invalid DNS response header')
    qname, pos = read_name(data, 12)
    if pos + 4 > len(data) or qname != name or data[pos:pos + 4] != struct.pack('!HH', qtype, 1):
        raise ValueError('mismatched DNS question')
    pos += 4
    if flags & 0x0200:
        return {'rcode': flags & 15, 'truncated': True, 'addresses': []}
    aliases, records = {}, []
    for _ in range(an):
        owner, pos = read_name(data, pos)
        if pos + 10 > len(data):
            raise ValueError('truncated DNS record')
        typ, cls, _, length = struct.unpack('!HHIH', data[pos:pos + 10])
        pos += 10
        end = pos + length
        if end > len(data):
            raise ValueError('truncated DNS record data')
        if cls == 1 and typ == 5:
            target, consumed = read_name(data, pos)
            if consumed != end or (owner in aliases and aliases[owner] != target):
                raise ValueError('invalid or ambiguous CNAME')
            aliases[owner] = target
        elif cls == 1 and typ == qtype:
            if length != (4 if qtype == 1 else 16):
                raise ValueError('invalid address answer')
            records.append((owner, str(ipaddress.ip_address(data[pos:end]))))
        pos = end
    reachable, current = set(), name
    while True:
        if current in reachable:
            raise ValueError('CNAME loop')
        reachable.add(current)
        if current not in aliases:
            break
        current = aliases[current]
    addresses = sorted({address for owner, address in records if owner in reachable})
    if any(owner in aliases for owner, _ in records if owner in reachable):
        raise ValueError('CNAME owner also contains an address')
    if flags & 15 and addresses:
        raise ValueError('error response contains usable address answers')
    return {'rcode': flags & 15, 'truncated': False, 'addresses': addresses}


def query(resolver, name, qtype=1):
    ident = secrets.randbelow(65536)
    packet = struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, 0) + question(name, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect((str(resolver), 53))
        sock.sendall(packet)
        return parse_response(sock.recv(4096), name, ident, qtype)


def compare(name, resolvers, allow_private=False, qtype=1):
    name = domain_name(name)
    if qtype not in (1, 28):
        raise ValueError('unsupported DNS question type')
    if len(resolvers) != 2 or resolvers[0] == resolvers[1]:
        raise ValueError('specify two different resolvers')
    parsed = []
    for value in resolvers:
        ip = ipaddress.ip_address(value)
        if (ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_reserved
                or (not ip.is_global and not (allow_private and (ip.is_private or ip.is_loopback)))):
            raise ValueError('invalid resolver; private addresses require explicit permission')
        parsed.append(ip)
    results = []
    for resolver in parsed:
        try:
            results.append({'resolver': str(resolver), 'result': query(resolver, name, qtype)})
        except (OSError, ValueError) as exc:
            results.append({'resolver': str(resolver), 'error': type(exc).__name__})
    return {'domain': name, 'question_type': 'A' if qtype == 1 else 'AAAA',
            'created_at': datetime.now(timezone.utc).isoformat(), 'results': results,
            'network_changes': False, 'automatic_route_change': False,
            'note': ('DNS is unauthenticated. CDN answers may legitimately differ; no blocking, egress, '
                     'or safety conclusion follows. No TCP fallback is performed.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domain')
    parser.add_argument('first_resolver')
    parser.add_argument('second_resolver')
    parser.add_argument('--allow-private-resolver', action='store_true', help='permit explicit local IPv4 DNS resolvers')
    parser.add_argument('--type', choices=('A', 'AAAA'), default='A')
    args = parser.parse_args()
    try:
        print(json.dumps(compare(args.domain, [args.first_resolver, args.second_resolver],
                                 args.allow_private_resolver, 1 if args.type == 'A' else 28), ensure_ascii=False, indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(1, 'DNS answer comparison failed: %s\n' % exc)


if __name__ == '__main__':
    main()
