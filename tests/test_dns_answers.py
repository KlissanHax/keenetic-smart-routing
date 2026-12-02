import socket
import random
import struct
import unittest
from unittest.mock import patch

from dns_answers import compare, parse_response, read_name
from dns_compare import question


def header(flags=0x8180, count=1):
    return struct.pack('!HHHHHH', 10, flags, 1, count, 0, 0) + question('example.com', 1)


def record(owner, typ, data):
    return owner + struct.pack('!HHIH', typ, 1, 60, len(data)) + data


class DNSAnswerTests(unittest.TestCase):
    def test_conflicting_alias_and_error_answers_are_rejected(self):
        address = record(b'\xc0\x0c', 1, socket.inet_aton('1.2.3.4'))
        cname = record(b'\xc0\x0c', 5, b'\x05alias\xc0\x0c')
        for response in (header(count=2) + cname + address,
                         header(flags=0x8183) + address):
            with self.subTest(response=response), self.assertRaises(ValueError):
                parse_response(response, 'example.com', 10)

    def test_only_answers_for_requested_name_and_cname_are_included(self):
        # alias.example.com is encoded as alias + pointer to the question.
        alias = b'\x05alias\xc0\x0c'
        unrelated = b'\x05other\xc0\x0c'
        response = (header(count=3) + record(b'\xc0\x0c', 5, alias) +
                    record(alias, 1, socket.inet_aton('1.2.3.4')) +
                    record(unrelated, 1, socket.inet_aton('5.6.7.8')))
        self.assertEqual(parse_response(response, 'example.com', 10)['addresses'], ['1.2.3.4'])

    def test_bad_ids_lengths_and_loops_are_rejected(self):
        for data in (header()[:-1], header() + record(b'\xc0\x0c', 1, b'\x01'),
                     header() + record(b'\xc0\x0c', 5, b'\xc0\x0c')):
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_response(data, 'example.com', 10)
        with self.assertRaises(ValueError):
            read_name(b'\xc0\x00', 0)
        with self.assertRaises(ValueError):
            parse_response(header(), 'example.com', 11)

    def test_truncated_response_does_not_claim_addresses(self):
        self.assertEqual(parse_response(header(flags=0x8380), 'example.com', 10)['addresses'], [])
        with self.assertRaises(ValueError):
            parse_response(header() + b'\x00' * 4096, 'example.com', 10)

    def test_ipv6_answers_require_aaaa_question(self):
        q = struct.pack('!HHHHHH', 10, 0x8180, 1, 1, 0, 0) + question('example.com', 28)
        packet = q + record(b'\xc0\x0c', 28, socket.inet_pton(socket.AF_INET6, '2001:4860:4860::8888'))
        self.assertEqual(parse_response(packet, 'example.com', 10, 28)['addresses'], ['2001:4860:4860::8888'])
        with self.assertRaises(ValueError):
            parse_response(packet, 'example.com', 10, 1)

    def test_mutated_answers_do_not_crash_parser(self):
        rng = random.Random(423)
        original = header() + record(b'\xc0\x0c', 1, socket.inet_aton('1.2.3.4'))
        for _ in range(1000):
            data = bytearray(original)
            for _ in range(rng.randrange(1, 5)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            try:
                parse_response(bytes(data), 'example.com', 10)
            except ValueError:
                pass

    @patch('dns_answers.query')
    def test_private_resolver_and_ru_require_explicit_scope(self, query):
        with self.assertRaises(ValueError):
            compare('example.com', ['192.168.1.1', '9.9.9.9'])
        with self.assertRaises(ValueError):
            compare('example.ru', ['192.168.1.1', '9.9.9.9'], True)
        query.assert_not_called()
        query.side_effect = [{'rcode': 0, 'truncated': False, 'addresses': ['1.2.3.4']}, TimeoutError()]
        result = compare('example.com', ['192.168.1.1', '9.9.9.9'], True)
        self.assertEqual(result['results'][1]['error'], 'TimeoutError')
        self.assertFalse(result['automatic_route_change'])
