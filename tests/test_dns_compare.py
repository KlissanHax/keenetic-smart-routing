import struct
import unittest
from unittest.mock import patch

import dns_compare


class DnsCompareTests(unittest.TestCase):
    def test_transaction_question_and_truncation_are_checked(self):
        q = dns_compare.question('example.com', 1)
        packet = struct.pack('!HHHHHH', 10, 0x8383, 1, 0, 0, 0) + q
        data = dns_compare.parse_response(packet, 'example.com', 1, 10)
        self.assertEqual(data['rcode'], 3)
        self.assertTrue(data['truncated'])
        self.assertFalse(data['answers_validated'])
        for bad in (packet[:-1], struct.pack('!H', 11) + packet[2:], packet[:12] + dns_compare.question('other.example', 1)):
            with self.assertRaises(ValueError):
                dns_compare.parse_response(bad, 'example.com', 1, 10)

    def test_receive_buffer_sized_reply_is_not_reported_as_complete(self):
        packet = struct.pack('!HHHHHH', 10, 0x8180, 1, 0, 0, 0) + dns_compare.question('example.com', 1)
        with self.assertRaises(ValueError):
            dns_compare.parse_response(packet + b'\x00' * (4096 - len(packet)), 'example.com', 1, 10)

    @patch('dns_compare.measure_one')
    @patch('dns_compare.socket.if_nametoindex', return_value=1)
    def test_explicit_interfaces_and_failures_are_reported(self, _, measure):
        measure.side_effect = [{'rcode': 0}, TimeoutError()]
        result = dns_compare.compare('example.com', '1.1.1.1', ['wan', 'vpn'])
        self.assertFalse(result['network_changes'])
        self.assertEqual(result['results'][1]['error'], 'TimeoutError')

    @patch('dns_compare.measure_one')
    def test_bad_inputs_are_rejected_before_network(self, measure):
        for domain, resolver, interfaces in [('site.ru', '1.1.1.1', ['wan', 'vpn']),
                                              ('example.com', '192.168.1.1', ['wan', 'vpn']),
                                              ('example.com', '1.1.1.1', ['wan', 'wan'])]:
            with self.subTest(domain=domain, resolver=resolver, interfaces=interfaces):
                with self.assertRaises(ValueError):
                    dns_compare.compare(domain, resolver, interfaces)
        measure.assert_not_called()

    @patch.object(dns_compare.socket, 'SO_BINDTODEVICE', 25, create=True)
    @patch('dns_compare.socket.socket')
    def test_bind_failure_does_not_send_unbound_query(self, factory):
        sock = factory.return_value.__enter__.return_value
        sock.setsockopt.side_effect = PermissionError()
        with self.assertRaises(PermissionError):
            dns_compare.measure_one('wan', '1.1.1.1', 'example.com', 1)
        sock.connect.assert_not_called()
        sock.sendall.assert_not_called()
