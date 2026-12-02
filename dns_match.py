"""Bounded in-memory matching of observed DNS errors to observed UDP queries."""
import re
import struct

from dns_reply import dns_error_from_frame


def message(packet):
    if len(packet) < 54 or packet[12:14] != b'\x08\x00':
        return None
    ip = 14
    if packet[ip] >> 4 != 4 or packet[ip + 9] != 17:
        return None
    ihl = (packet[ip] & 15) * 4
    if ihl < 20 or struct.unpack('!H', packet[ip + 6:ip + 8])[0] & 0x3fff:
        return None
    size = struct.unpack('!H', packet[ip + 2:ip + 4])[0]
    udp = ip + ihl
    if size < ihl + 20 or ip + size > len(packet) or udp + 20 > len(packet):
        return None
    source, destination, length, _ = struct.unpack('!HHHH', packet[udp:udp + 8])
    if length < 20 or udp + length > ip + size:
        return None
    dns = packet[udp + 8:udp + length]
    if dns[4:6] != b'\x00\x01':
        return None
    return (packet[ip + 12:ip + 16], packet[ip + 16:ip + 20], source, destination, dns)


def query_question(dns):
    if dns[2] & 0xf8 or dns[3] & 0x0f:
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
    return domain, 'A' if qtype == 1 else 'AAAA'


class QueryMatcher:
    """Store recent tuples only in memory; no IP address is returned or logged."""
    def __init__(self, maximum=4096, ttl=15):
        self.pending = {}
        self.maximum = maximum
        self.ttl = ttl
        self.next_prune = 0

    def prune(self, now):
        if now >= self.next_prune:
            self.pending = {key: when for key, when in self.pending.items() if 0 <= now - when <= self.ttl}
            self.next_prune = now + 5

    def observe(self, packet, now):
        parsed = message(packet)
        if parsed is None:
            return None
        source_ip, dest_ip, source_port, dest_port, dns = parsed
        self.prune(now)
        if dest_port == 53 and not dns[2] & 0x80:
            question = query_question(dns)
            if question:
                key = (source_ip, dest_ip, source_port, dns[:2], *question)
                if key in self.pending or len(self.pending) < self.maximum:
                    self.pending[key] = now
            return None
        if source_port != 53:
            return None
        reply = dns_error_from_frame(packet)
        if not reply:
            return None
        key = (dest_ip, source_ip, dest_port, dns[:2], reply['domain'], reply['type'])
        # A single packet can be observed on more than one interface. Keep the
        # short-lived query so duplicate responses are not mislabeled unmatched.
        when = self.pending.get(key)
        return bool(when is not None and 0 <= now - when <= self.ttl)
