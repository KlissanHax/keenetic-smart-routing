import struct
import unittest
from unittest.mock import patch

import dns_compare


class DnsCompareTests(unittest.TestCase):
    def test_public_cname_against_nxdomain_is_dns_only(self):
        name = 'www.example.org'
        def reply(code, answers, body):
            wire = struct.pack('!HHHHHH', 10, 0x8180 | code, 1, answers, 0, 0)
            return dns_compare.parse_response(wire + dns_compare.question(name, 1) + body, name, 1, 10)
        alias = b'\x03cdn\x07example\x03net\0'
        cname = b'\xc0\x0c' + struct.pack('!HHIH', 5, 1, 90, len(alias)) + alias
        record = alias + struct.pack('!HHIH', 1, 1, 90, 4)
        wan = dict(interface='wan', result=reply(0, 2, cname + record + bytes([1, 1, 1, 1])))
        vpn = dict(interface='vpn', result=reply(3, 0, b''))
        for rows in ([wan, vpn], [vpn, wan]):
            result = dns_compare.dns_advice(rows)
            self.assertEqual(result['nxdomain_interface'], 'vpn')
            self.assertEqual(result['address_interface'], 'wan')
            self.assertFalse(result['automatic_route_change'])
            self.assertFalse(result['blocking_confirmed'])
        for response in (reply(0, 0, b''), reply(0, 1, cname),
                         reply(0, 2, cname + record + bytes([192, 168, 1, 1])),
                         dict(wan['result'], truncated=True), dict(wan['result'], rcode=2)):
            self.assertIsNone(dns_compare.dns_advice([dict(wan, result=response), vpn]))
        self.assertIsNone(dns_compare.dns_advice([wan, dict(vpn, error='TimeoutError')]))
        self.assertIsNone(dns_compare.dns_advice([wan, dict(vpn, interface='wan')]))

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
