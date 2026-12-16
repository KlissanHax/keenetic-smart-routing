"""Explicit UDP DNS code comparison across interfaces; no route changes."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import secrets
import socket
import struct
import time
import ssl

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
    from dns_answers import parse_response as parse_addresses
    parsed = parse_addresses(data, name, ident, qtype)
    addresses = [ipaddress.ip_address(a) for a in parsed['addresses']]
    public = bool(addresses) and all(ip.is_global and not ip.is_multicast for ip in addresses)
    return dict(rcode=parsed['rcode'], truncated=parsed['truncated'], advertised_answer_count=an,
                public_answer=public, answers_validated=False)


def dns_advice(results):
    # Saved reports are untrusted. Never act on a diagnosis supplied by a file.
    if len(results) != 2 or results[0].get('interface') == results[1].get('interface'):
        return None
    for negative, positive in (results, results[::-1]):
        if 'error' in negative or 'error' in positive:
            return None
        a, b = negative.get('result', {}), positive.get('result', {})
        count = b.get('advertised_answer_count')
        if (a.get('truncated') is False and b.get('truncated') is False
                and a.get('rcode') == 3 and a.get('public_answer') is False
                and type(b.get('rcode')) is int and b['rcode'] == 0
                and b.get('public_answer') is True and type(count) is int and 1 <= count <= 128):
            return dict(state='dns_path_disagreement', nxdomain_interface=negative['interface'],
                        address_interface=positive['interface'], automatic_route_change=False,
                        blocking_confirmed=False)
    return None


TLS_NAMES = {'9.9.9.9': 'dns.quad9.net', '149.112.112.112': 'dns.quad9.net',
             '8.8.8.8': 'dns.google', '8.8.4.4': 'dns.google',
             '1.1.1.1': 'cloudflare-dns.com', '1.0.0.1': 'cloudflare-dns.com'}


def read_exact(stream, length, deadline):
    data = bytearray()
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('DNS read expired')
        stream.settimeout(remaining)
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise ValueError('incomplete DNS frame')
        data.extend(chunk)
    return bytes(data)


def measure_tls(interface, resolver, name, qtype):
    from interface_compare import verify_binding, verify_source
    if resolver not in TLS_NAMES or not hasattr(socket, 'SO_BINDTODEVICE'):
        raise ValueError('unsupported secure comparison')
    ident = secrets.randbelow(65536)
    wire = query_packet(name, qtype, ident)
    context = ssl.create_default_context()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(4)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode('ascii') + b'\0')
        verify_binding(raw, interface)
        raw.connect((resolver, 853))
        verify_binding(raw, interface)
        verify_source(raw, interface)
        with context.wrap_socket(raw, server_hostname=TLS_NAMES[resolver]) as stream:
            stream.sendall(struct.pack('!H', len(wire)) + wire)
            deadline = time.monotonic() + 4
            length, = struct.unpack('!H', read_exact(stream, 2, deadline))
            if not 12 <= length < 4096:
                raise ValueError('invalid DNS message length')
            return parse_response(read_exact(stream, length, deadline), name, qtype, ident)


def measure_one(interface, resolver, name, qtype):
    if not hasattr(socket, 'SO_BINDTODEVICE'):
        raise OSError('interface binding is unavailable')
    ident = secrets.randbelow(65536)
    from interface_compare import verify_binding, verify_source
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode('ascii') + b'\0')
        sock.connect((resolver, 53))
        verify_binding(sock, interface)
        verify_source(sock, interface)
        sock.sendall(query_packet(name, qtype, ident))
        return parse_response(sock.recv(4096), name, qtype, ident)


def compare(name, resolver, interfaces, qtype=1, *, secure=False):
    import re
    name = domain_name(name)
    address = ipaddress.ip_address(resolver)
    if address.version != 4 or not address.is_global or address.is_multicast:
        raise ValueError('resolver must be a public IPv4 address')
    if (len(interfaces) != 2 or interfaces[0] == interfaces[1]
            or any(not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', interface) for interface in interfaces)):
        raise ValueError('select two different interface names')
    if secure and str(address) not in TLS_NAMES:
        raise ValueError('no trusted TLS name configured for this resolver')
    question(name, qtype)  # validate before any socket is opened
    for interface in interfaces:
        socket.if_nametoindex(interface)
    results = []
    for interface in interfaces:
        try:
            results.append({'interface': interface, 'result': measure_one(interface, str(address), name, qtype)})
        except (OSError, ValueError) as exc:
            results.append({'interface': interface, 'error': type(exc).__name__})
        if secure:
            try:
                results[-1]['tls_result'] = measure_tls(interface, str(address), name, qtype)
            except (OSError, ValueError) as exc:
                results[-1]['tls_error'] = type(exc).__name__
    return {'domain': name, 'resolver': str(address), 'created_at': datetime.now(timezone.utc).isoformat(),
            'question_type': 'A' if qtype == 1 else 'AAAA',
            'results': results, 'dns_advice': dns_advice(results), 'network_changes': False,
            'note': ('Unencrypted DNS replies are not authenticated; address ownership, actual egress, '
                     'VPN health and censorship are not established. No TCP fallback is performed.')}


def series_state(series, now):
    """Derive a DNS-only hint from three independent observations, never a route decision."""
    from confirmation import _time
    if not isinstance(series, list) or len(series) != 3:
        raise ValueError('expected three comparisons')
    previous = scope = None
    directions = []
    for row in series:
        if not isinstance(row, dict) or row.get('network_changes') is not False:
            raise ValueError('invalid comparison')
        stamp = _time(row.get('created_at'))
        if not 0 <= (now - stamp).total_seconds() <= 3600:
            return 'expired'
        if previous is not None and (stamp - previous).total_seconds() < 300:
            raise ValueError('observations too close or reversed')
        previous = stamp
        results = row.get('results')
        if not isinstance(results, list) or len(results) != 2 or not all(isinstance(i, dict) for i in results):
            raise ValueError('invalid observations')
        current = (row.get('domain'), row.get('resolver'), row.get('question_type'),
                   tuple(sorted(i['interface'] for i in results)))
        if scope is not None and current != scope:
            raise ValueError('mixed observations')
        scope = current
        advice = dns_advice(results)
        directions.append(advice['nxdomain_interface'] if advice else None)
    if all(directions) and len(set(directions)) == 1:
        return 'consistent_difference'
    if any(directions):
        return 'unstable_difference'
    return 'inconclusive'


def repeat_comparison(name, resolver, interfaces, qtype, *, sleep=time.sleep, secure=False):
    rows = []
    for index in range(3):
        if index:
            sleep(300)
        rows.append(compare(name, resolver, interfaces[::-1] if index == 1 else interfaces, qtype, secure=secure))
    return dict(rows[-1], rounds=rows, dns_series_state=series_state(rows, datetime.now(timezone.utc)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domain')
    parser.add_argument('resolver', help='explicit public IPv4 DNS resolver')
    parser.add_argument('first_interface')
    parser.add_argument('second_interface')
    parser.add_argument('--type', choices=('A', 'AAAA'), default='A')
    parser.add_argument('--repeat', action='store_true', help='three serial comparisons five minutes apart')
    parser.add_argument('--secure', action='store_true', help='also compare DNS over TLS on both paths')
    args = parser.parse_args()
    try:
        run = repeat_comparison if args.repeat else compare
        print(json.dumps(run(args.domain, args.resolver, [args.first_interface, args.second_interface],
                                 1 if args.type == 'A' else 28, secure=args.secure), ensure_ascii=False, indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(1, 'DNS comparison failed: %s\n' % exc)


if __name__ == '__main__':
    main()
