import struct
import random
import unittest

from dns_reply import dns_error_from_frame


def frame(code=3, flags=0x81, qtype=1, source=53, name=b'\x07example\x03com\x00'):
    dns = b'\x12\x34' + bytes([flags, code]) + b'\x00\x01' + b'\x00\x00' * 3 + name + struct.pack('!HH', qtype, 1)
    udp = struct.pack('!HHHH', source, 50000, len(dns) + 8, 0) + dns
    ip = b'\x45\x00' + struct.pack('!H', len(udp) + 20) + b'\x00\x00\x00\x00\x40\x11\x00\x00' + b'\x01\x01\x01\x01\xc0\xa8\x01\x01'
    return b'\x00' * 12 + b'\x08\x00' + ip + udp


class DnsReplyTests(unittest.TestCase):
    def test_errors_are_passive_signals_only(self):
        self.assertEqual(dns_error_from_frame(frame()), {'domain': 'example.com', 'type': 'A', 'response': 'NXDOMAIN'})
        self.assertEqual(dns_error_from_frame(frame(code=2, qtype=28))['response'], 'SERVFAIL')

    def test_non_errors_requests_and_unsupported_types_ignored(self):
        for packet in (frame(code=0), frame(flags=0x01), frame(flags=0x83), frame(source=1234), frame(qtype=15)):
            self.assertIsNone(dns_error_from_frame(packet))

    def test_malformed_and_nonpublic_names_ignored(self):
        for packet in (frame()[:-1], frame(name=b'\xc0\x0c'), frame(name=b'\x01a\x05local\x00'),
                       frame(name=b'\x04-bad\x03com\x00')):
            self.assertIsNone(dns_error_from_frame(packet))

    def test_all_truncations_are_safe(self):
        packet = frame()
        for end in range(len(packet)):
            self.assertIsNone(dns_error_from_frame(packet[:end]))

    def test_mutated_frames_do_not_crash_decoder(self):
        rng = random.Random(6822)
        original = frame()
        for _ in range(1000):
            data = bytearray(original)
            for _ in range(rng.randrange(1, 5)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            result = dns_error_from_frame(bytes(data))
            self.assertTrue(result is None or isinstance(result, dict))
