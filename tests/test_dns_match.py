import struct
import random
import unittest

from dns_match import QueryMatcher


def frame(reply=False, transaction=b'\x12\x34', client_port=50000, qtype=1):
    name = b'\x07example\x03com\x00'
    dns = transaction + (b'\x81\x83' if reply else b'\x01\x00') + b'\x00\x01' + b'\x00\x00' * 3 + name + struct.pack('!HH', qtype, 1)
    source, destination = (53, client_port) if reply else (client_port, 53)
    udp = struct.pack('!HHHH', source, destination, len(dns) + 8, 0) + dns
    client, resolver = b'\xc0\xa8\x01\x01', b'\x01\x01\x01\x01'
    ip = b'\x45\x00' + struct.pack('!H', len(udp) + 20) + b'\x00\x00\x00\x00\x40\x11\x00\x00' + (resolver + client if reply else client + resolver)
    return b'\x00' * 12 + b'\x08\x00' + ip + udp


class QueryMatcherTests(unittest.TestCase):
    def test_duplicate_response_on_another_interface_still_matches(self):
        matcher = QueryMatcher()
        self.assertIsNone(matcher.observe(frame(), 10))
        self.assertTrue(matcher.observe(frame(reply=True), 11))
        self.assertTrue(matcher.observe(frame(reply=True), 12))

    def test_mismatched_id_port_type_and_expiry_are_unmatched(self):
        for kwargs in ({'transaction': b'\x12\x35'}, {'client_port': 50001}, {'qtype': 28}):
            matcher = QueryMatcher()
            matcher.observe(frame(), 10)
            self.assertFalse(matcher.observe(frame(reply=True, **kwargs), 11))
        matcher = QueryMatcher(ttl=15)
        matcher.observe(frame(), 10)
        self.assertFalse(matcher.observe(frame(reply=True), 26))

    def test_memory_bound_and_invalid_frames(self):
        matcher = QueryMatcher(maximum=1)
        matcher.observe(frame(), 10)
        matcher.observe(frame(client_port=50001), 10)
        self.assertEqual(len(matcher.pending), 1)
        self.assertFalse(matcher.observe(frame(reply=True, client_port=50001), 11))
        for size in range(len(frame())):
            self.assertIsNone(matcher.observe(frame()[:size], 12))

    def test_idle_cache_can_be_pruned_without_packets(self):
        matcher = QueryMatcher(ttl=15)
        matcher.observe(frame(), 10)
        matcher.prune(30)
        self.assertEqual(matcher.pending, {})

    def test_mutated_packets_do_not_crash(self):
        rng = random.Random(159)
        matcher = QueryMatcher()
        for _ in range(1000):
            data = bytearray(frame(reply=bool(rng.randrange(2))))
            for _ in range(rng.randrange(1, 5)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            result = matcher.observe(bytes(data), 10)
            self.assertIn(result, (None, True, False))
