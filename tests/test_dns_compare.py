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

    def test_serial_dns_history(self):
        from datetime import datetime, timedelta, timezone
        from dashboard import read_dns_comparison
        import tempfile
        import json
        from pathlib import Path
        now = datetime.now(timezone.utc)
        common = dict(answers_validated=False, truncated=False)
        good = dict(interface='direct', result=dict(common, rcode=0, public_answer=True, advertised_answer_count=1))
        bad = dict(interface='tunnel', result=dict(common, rcode=3, public_answer=False, advertised_answer_count=0))
        rows = [dict(domain='example.org', resolver='1.1.1.1', question_type='A', network_changes=False,
                     created_at=(now-timedelta(minutes=m)).isoformat(), results=order)
                for m, order in [(10,[good,bad]),(5,[bad,good]),(0,[good,bad])]]
        waits = []
        with patch('dns_compare.compare', side_effect=rows) as measure:
            data = dns_compare.repeat_comparison('example.org','1.1.1.1',['direct','tunnel'],1,sleep=waits.append)
        self.assertEqual(waits,[300,300])
        self.assertEqual(measure.call_args_list[1].args[2], ['tunnel','direct'])
        self.assertEqual(data['dns_series_state'],'consistent_difference')
        self.assertEqual(dns_compare.series_state(rows,now+timedelta(hours=1)),'expired')
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/'history.json'
            path.write_text(json.dumps(data))
            self.assertEqual(read_dns_comparison(path)['dns_series_state'],'consistent_difference')
            rows[1]['results'] = [dict(interface='tunnel',error='TimeoutError'), good]
            path.write_text(json.dumps(data))
            self.assertEqual(read_dns_comparison(path)['dns_series_state'],'unstable_difference')
            rows[1]['resolver']='8.8.8.8'
            path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                read_dns_comparison(path)
        with self.assertRaises(ValueError):
            dns_compare.series_state([rows[0]]*3,now)

    @patch('dns_compare.socket.if_nametoindex', return_value=1)
    @patch('dns_compare.measure_tls')
    @patch('dns_compare.measure_one')
    def test_secure_check_opt_in_and_failures(self, udp, tls, index):
        udp.side_effect = TimeoutError()
        tls.side_effect = [OSError(), {'rcode':0}]
        args = ('example.org', '9.9.9.9', ['wan','vpn'])
        dns_compare.compare(*args)
        tls.assert_not_called()
        rows = dns_compare.compare(*args, secure=True)['results']
        self.assertIn('tls_error', rows[0])
        self.assertEqual(rows[1]['tls_result']['rcode'], 0)
        self.assertEqual(udp.call_count,4)
        with self.assertRaises(ValueError):
            dns_compare.compare('example.org', '8.8.8.7', args[2], secure=True)
        self.assertEqual(udp.call_count,4)

    def test_fragmented_dns_read_and_deadline(self):
        from unittest.mock import Mock
        stream = Mock()
        stream.recv.side_effect = [b'a', b'bc', b'']
        deadline = dns_compare.time.monotonic() + 10
        self.assertEqual(dns_compare.read_exact(stream,3,deadline), b'abc')
        with self.assertRaises(ValueError):
            dns_compare.read_exact(stream,1,deadline)
        with self.assertRaises(TimeoutError):
            dns_compare.read_exact(stream,1,0)

    def test_dns_prompt_cancel_and_private_export(self):
        import sys, tempfile, json
        from io import StringIO
        from contextlib import redirect_stdout, redirect_stderr
        from pathlib import Path
        with tempfile.TemporaryDirectory() as work, patch('confirm_change.prompt') as prompt, \
                patch('confirm_change.require_operator'), patch('dns_compare.compare') as measure, \
                patch('dns_compare.socket.if_nametoindex', return_value=1), \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            path = Path(work)/'dns.json'
            argv = ['dns_compare.py','site.example','9.9.9.9','wan','vpn','--secure','--out',
                    str(path),'--browser-confirm','--panel-identity','123','123']
            with patch.object(sys, 'argv', argv):
                for choice in ('expired','cancel','invalid'):
                    prompt.return_value = choice
                    self.assertEqual(dns_compare.main(),2)
                    measure.assert_not_called()
                    self.assertFalse(path.exists())
                prompt.return_value = 'confirm'
                measure.return_value = dict(network_changes=False)
                self.assertEqual(dns_compare.main(),0)
                self.assertEqual(json.loads(path.read_text()),measure.return_value)
                self.assertNotIn(str(path), str(prompt.call_args))
                with self.assertRaises(SystemExit):
                    dns_compare.main()
                measure.assert_called_once()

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
