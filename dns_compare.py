"""Explicit UDP DNS code comparison across interfaces; no route changes."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import secrets
import socket
import struct

from export_selection import domain_name


def question(name, qtype):
    if qtype not in (1, 28):
        raise ValueError('unsupported DNS question type')
    return b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.')) + b'\x00' + struct.pack('!HH', qtype, 1)


def query_packet(name, qtype, ident):
    if not isinstance(ident, int) or not 0 <= ident <= 65535:
        raise ValueError('invalid transaction ID')
    return struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, 0) + question(name, qtype)


def parse_response(data, name, qtype, ident):
    # recv(4096) cannot distinguish an exact-size datagram from one cut off
    # by the receive buffer, even if the DNS TC bit was not set by the sender.
    if len(data) < 12 or len(data) >= 4096:
        raise ValueError('short or possibly truncated DNS response')
    response_id, flags, qd, an, _, _ = struct.unpack('!HHHHHH', data[:12])
    expected = question(name, qtype)
    if response_id != ident or not flags & 0x8000 or flags & 0x7800 or qd != 1 or data[12:12 + len(expected)].lower() != expected:
        raise ValueError('mismatched DNS response')
    return {'rcode': flags & 15, 'truncated': bool(flags & 0x0200), 'advertised_answer_count': an,
            'answers_validated': False}


def measure_one(interface, resolver, name, qtype):
    if not hasattr(socket, 'SO_BINDTODEVICE'):
        raise OSError('interface binding is unavailable')
    ident = secrets.randbelow(65536)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode('ascii') + b'\0')
        sock.connect((resolver, 53))
        sock.sendall(query_packet(name, qtype, ident))
        return parse_response(sock.recv(4096), name, qtype, ident)


def compare(name, resolver, interfaces, qtype=1):
    import re
    name = domain_name(name)
    address = ipaddress.ip_address(resolver)
    if address.version != 4 or not address.is_global or address.is_multicast:
        raise ValueError('resolver must be a public IPv4 address')
    if (len(interfaces) != 2 or interfaces[0] == interfaces[1]
            or any(not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', interface) for interface in interfaces)):
        raise ValueError('select two different interface names')
    question(name, qtype)  # validate before any socket is opened
    for interface in interfaces:
        socket.if_nametoindex(interface)
    results = []
    for interface in interfaces:
        try:
            results.append({'interface': interface, 'result': measure_one(interface, str(address), name, qtype)})
        except (OSError, ValueError) as exc:
            results.append({'interface': interface, 'error': type(exc).__name__})
    return {'domain': name, 'resolver': str(address), 'created_at': datetime.now(timezone.utc).isoformat(),
            'question_type': 'A' if qtype == 1 else 'AAAA',
            'results': results, 'network_changes': False,
            'note': ('Unencrypted DNS replies are not authenticated; answer records, actual egress, '
                     'VPN health and censorship are not established. No TCP fallback is performed.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domain')
    parser.add_argument('resolver', help='explicit public IPv4 DNS resolver')
    parser.add_argument('first_interface')
    parser.add_argument('second_interface')
    parser.add_argument('--type', choices=('A', 'AAAA'), default='A')
    args = parser.parse_args()
    try:
        print(json.dumps(compare(args.domain, args.resolver, [args.first_interface, args.second_interface],
                                 1 if args.type == 'A' else 28), ensure_ascii=False, indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(1, 'DNS comparison failed: %s\n' % exc)


if __name__ == '__main__':
    main()
