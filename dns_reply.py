"""Decode a narrow subset of passive DNS error replies; no packet capture here."""
import re
import struct


def dns_error_from_frame(packet):
    """Return name/type/error for IPv4 UDP DNS NXDOMAIN/SERVFAIL, else None.

    This does not verify transaction IDs, request/response matching, DNSSEC,
    the resolver's identity, or whether the application's request failed.
    """
    if len(packet) < 54 or packet[12:14] != b'\x08\x00':
        return None
    ip = 14
    if packet[ip] >> 4 != 4 or packet[ip + 9] != 17:
        return None
    ihl = (packet[ip] & 15) * 4
    if ihl < 20 or struct.unpack('!H', packet[ip + 6:ip + 8])[0] & 0x3fff:
        return None
    ip_length = struct.unpack('!H', packet[ip + 2:ip + 4])[0]
    udp = ip + ihl
    if ip_length < ihl + 20 or ip + ip_length > len(packet) or udp + 20 > len(packet):
        return None
    if struct.unpack('!H', packet[udp:udp + 2])[0] != 53:
        return None
    length = struct.unpack('!H', packet[udp + 4:udp + 6])[0]
    if length < 20 or udp + length > ip + ip_length:
        return None
    dns = packet[udp + 8:udp + length]
    if not dns[2] & 0x80 or dns[2] & 0x7a or dns[4:6] != b'\x00\x01':
        return None
    code = dns[3] & 15
    if code not in (2, 3):
        return None
    pos, labels = 12, []
    while pos < len(dns):
        size = dns[pos]
        pos += 1
        if size == 0:
            break
        if size > 63 or pos + size > len(dns):
            return None
        try:
            label = dns[pos:pos + size].decode('ascii').lower()
        except UnicodeError:
            return None
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label):
            return None
        labels.append(label)
        pos += size
    else:
        return None
    if pos + 4 > len(dns):
        return None
    qtype, qclass = struct.unpack('!HH', dns[pos:pos + 4])
    domain = '.'.join(labels)
    if (len(labels) < 2 or len(domain) > 253 or qclass != 1 or qtype not in (1, 28)
            or domain.endswith(('.lan', '.local', '.arpa', '.home', '.internal', '.localhost'))):
        return None
    return {'domain': domain, 'type': 'A' if qtype == 1 else 'AAAA',
            'response': 'SERVFAIL' if code == 2 else 'NXDOMAIN'}
