import struct
import subprocess
import sys
import threading
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

from observer import PacketRateGuard, argument_parser, compact_seen, control_state, dispatch_observation, log_event, main, maybe_udp_dns, name_from_query, start_worker, validate_drop_ids, verify_drop_ids


def packet(domain="example.com"):
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split("."))
    dns = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00\x00\x01\x00\x01"
    udp = struct.pack("!HHHH", 40000, 53, 8 + len(dns), 0) + dns
    ip = bytearray(20)
    ip[0] = 0x45
    ip[9] = 17
    ip[2:4] = struct.pack("!H", len(ip) + len(udp))
    return b"\x00" * 12 + b"\x08\x00" + bytes(ip) + udp


class ObserverTests(unittest.TestCase):
    def setUp(self):
        patcher = patch('observer.stop', threading.Event())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_log_byte_budget_stops_without_writing_oversized_record(self):
        output, event = StringIO(), threading.Event()
        with patch('observer.stop', event), patch('observer.records', 0), patch('observer.log_bytes', 0), \
             patch('observer.log_byte_limit', 100), patch('observer.log_byte_limit_reached', False), redirect_stdout(output):
            log_event('seen', 'example.com')
            before = output.getvalue()
            self.assertTrue(before)
            log_event('result', 'example.com', 'x' * 200)
            self.assertEqual(output.getvalue(), before)
            self.assertTrue(event.is_set())
            import observer
            self.assertTrue(observer.log_byte_limit_reached)

    def test_log_write_error_requests_stop_without_retrying(self):
        event = threading.Event()
        with patch('observer.stop', event), patch('observer.records', 0), patch('observer.log_bytes', 0), \
             patch('observer.log_write_failed', False), patch('builtins.print', side_effect=OSError('disk full')) as output:
            log_event('seen', 'example.com')
            import observer
            self.assertTrue(observer.log_write_failed)
            self.assertTrue(event.is_set())
            self.assertEqual(observer.records, 0)
            output.assert_called_once()

    def test_log_write_error_ends_main_loop_without_capture(self):
        event = threading.Event()
        with ExitStack() as stack:
            for name in ('setgroups', 'setgid', 'setuid'):
                stack.enter_context(patch('observer.os.' + name, create=True))
            stack.enter_context(patch('observer.os.getuid', return_value=1234, create=True))
            stack.enter_context(patch('observer.os.getresuid', create=True))
            stack.enter_context(patch('observer.os.getresgid', create=True))
            stack.enter_context(patch('observer.socket.AF_PACKET', 17, create=True))
            sock = stack.enter_context(patch('observer.socket.socket')).return_value
            stack.enter_context(patch('observer.verify_drop_ids'))
            stack.enter_context(patch('observer.read_identity', return_value=None))
            stack.enter_context(patch('observer.signal.signal'))
            stack.enter_context(patch('observer.stop', event))
            stack.enter_context(patch('observer.records', 0))
            stack.enter_context(patch('observer.log_bytes', 0))
            stack.enter_context(patch('observer.log_write_failed', False))
            stack.enter_context(patch('observer.log_byte_limit_reached', False))
            select = stack.enter_context(patch('observer.select.select'))
            output = stack.enter_context(patch('builtins.print', side_effect=[None, OSError('disk full'), None]))
            stack.enter_context(patch('builtins.open', return_value=StringIO('CapEff:\t0000000000000000\n')))
            main(['--uid', '1234', '--gid', '1234'])
        self.assertTrue(event.is_set())
        self.assertIn('"reason":"log_write_error"', output.call_args_list[-1].args[0])
        select.assert_not_called()
        sock.close.assert_called_once()

    def test_controlled_observer_does_not_start_without_process_identity(self):
        output = StringIO()
        with ExitStack() as stack:
            for name in ('setgroups', 'setgid', 'setuid'):
                stack.enter_context(patch('observer.os.' + name, create=True))
            close = stack.enter_context(patch('observer.os.close'))
            stack.enter_context(patch('observer.os.getuid', return_value=1234, create=True))
            stack.enter_context(patch('observer.os.getresuid', create=True))
            stack.enter_context(patch('observer.os.getresgid', create=True))
            stack.enter_context(patch('observer.socket.AF_PACKET', 17, create=True))
            sock = stack.enter_context(patch('observer.socket.socket')).return_value
            stack.enter_context(patch('observer.verify_drop_ids'))
            stack.enter_context(patch('observer.open_control_dir', return_value=10))
            stack.enter_context(patch('observer.read_identity', return_value=None))
            worker = stack.enter_context(patch('observer.start_worker'))
            logger = stack.enter_context(patch('observer.log_event'))
            stack.enter_context(patch('builtins.open', return_value=StringIO('CapEff:\t0000000000000000\n')))
            stack.enter_context(redirect_stdout(output))
            stack.enter_context(redirect_stderr(StringIO()))
            with self.assertRaises(SystemExit):
                main(['--uid', '1234', '--gid', '1234', '--control-dir', 'unused'])
        close.assert_called_once_with(10)
        sock.close.assert_called_once()
        worker.assert_not_called()
        logger.assert_not_called()
        self.assertNotIn('observer started', output.getvalue())

    def test_capture_failure_exits_with_recorded_reason(self):
        output = StringIO()
        with ExitStack() as stack:
            for name in ('setgroups', 'setgid', 'setuid'):
                stack.enter_context(patch('observer.os.' + name, create=True))
            stack.enter_context(patch('observer.os.getuid', return_value=1234, create=True))
            stack.enter_context(patch('observer.os.getresuid', create=True))
            stack.enter_context(patch('observer.os.getresgid', create=True))
            stack.enter_context(patch('observer.socket.AF_PACKET', 17, create=True))
            sock = stack.enter_context(patch('observer.socket.socket')).return_value
            stack.enter_context(patch('observer.verify_drop_ids'))
            stack.enter_context(patch('observer.read_identity', return_value=None))
            stack.enter_context(patch('observer.select.select', side_effect=OSError('capture unavailable')))
            stack.enter_context(patch('observer.signal.signal'))
            stack.enter_context(patch('observer.log_event'))
            stack.enter_context(patch('builtins.open', return_value=StringIO('CapEff:\t0000000000000000\n')))
            stack.enter_context(redirect_stdout(output))
            main(['--uid', '1234', '--gid', '1234'])
        self.assertIn('"reason":"capture_error"', output.getvalue())
        sock.close.assert_called_once()

    def test_interrupted_select_is_reported_as_signal(self):
        output, handlers = StringIO(), {}
        def remember_signal(number, handler):
            handlers[number] = handler
        def interrupted(*_args):
            handlers[15](15, None)
            raise InterruptedError()
        with ExitStack() as stack:
            for name in ('setgroups', 'setgid', 'setuid'):
                stack.enter_context(patch('observer.os.' + name, create=True))
            stack.enter_context(patch('observer.os.getuid', return_value=1234, create=True))
            stack.enter_context(patch('observer.os.getresuid', create=True))
            stack.enter_context(patch('observer.os.getresgid', create=True))
            stack.enter_context(patch('observer.socket.AF_PACKET', 17, create=True))
            stack.enter_context(patch('observer.socket.socket'))
            stack.enter_context(patch('observer.verify_drop_ids'))
            stack.enter_context(patch('observer.read_identity', return_value=None))
            stack.enter_context(patch('observer.select.select', side_effect=interrupted))
            stack.enter_context(patch('observer.signal.signal', side_effect=remember_signal))
            stack.enter_context(patch('observer.log_event'))
            stack.enter_context(patch('builtins.open', return_value=StringIO('CapEff:\t0000000000000000\n')))
            stack.enter_context(redirect_stdout(output))
            main(['--uid', '1234', '--gid', '1234'])
        self.assertIn('"reason":"signal"', output.getvalue())

    def test_control_failure_exits_capture_loop_with_recorded_reason(self):
        output = StringIO()
        with ExitStack() as stack:
            for name in ('setgroups', 'setgid', 'setuid', 'close'):
                stack.enter_context(patch('observer.os.' + name, create=True))
            stack.enter_context(patch('observer.os.getuid', return_value=1234, create=True))
            stack.enter_context(patch('observer.os.getresuid', create=True))
            stack.enter_context(patch('observer.os.getresgid', create=True))
            stack.enter_context(patch('observer.socket.AF_PACKET', 17, create=True))
            stack.enter_context(patch('observer.socket.socket'))
            stack.enter_context(patch('observer.verify_drop_ids'))
            stack.enter_context(patch('observer.open_control_dir', return_value=10))
            stack.enter_context(patch('observer.consume_stop', side_effect=ValueError('bad control')))
            stack.enter_context(patch('observer.read_identity', return_value={'boot_id': 'a' * 36, 'start_ticks': 1}))
            stack.enter_context(patch('observer.eligible_instance', return_value=True))
            stack.enter_context(patch('observer.select.select', return_value=([], [], [])))
            stack.enter_context(patch('observer.signal.signal'))
            stack.enter_context(patch('observer.log_event'))
            stack.enter_context(patch('builtins.open', return_value=StringIO('CapEff:\t0000000000000000\n')))
            stack.enter_context(redirect_stdout(output))
            main(['--uid', '1234', '--gid', '1234', '--control-dir', 'unused'])
        self.assertIn('"reason":"control_error"', output.getvalue())

    def test_controlled_observer_stops_when_identity_becomes_unverifiable(self):
        output = StringIO()
        with ExitStack() as stack:
            for name in ('setgroups', 'setgid', 'setuid', 'close'):
                stack.enter_context(patch('observer.os.' + name, create=True))
            stack.enter_context(patch('observer.os.getuid', return_value=1234, create=True))
            stack.enter_context(patch('observer.os.getresuid', create=True))
            stack.enter_context(patch('observer.os.getresgid', create=True))
            stack.enter_context(patch('observer.socket.AF_PACKET', 17, create=True))
            stack.enter_context(patch('observer.socket.socket'))
            stack.enter_context(patch('observer.verify_drop_ids'))
            stack.enter_context(patch('observer.open_control_dir', return_value=10))
            stack.enter_context(patch('observer.read_identity', return_value={'boot_id': 'a' * 36, 'start_ticks': 1}))
            eligible = stack.enter_context(patch('observer.eligible_instance', side_effect=[True, False]))
            stack.enter_context(patch('observer.time.monotonic', side_effect=[0, 0, 0, 0, 6, 6]))
            stack.enter_context(patch('observer.select.select', return_value=([], [], [])))
            stack.enter_context(patch('observer.signal.signal'))
            stack.enter_context(patch('observer.log_event'))
            stack.enter_context(patch('builtins.open', return_value=StringIO('CapEff:\t0000000000000000\n')))
            stack.enter_context(redirect_stdout(output))
            main(['--uid', '1234', '--gid', '1234', '--control-dir', 'unused'])
        self.assertEqual(eligible.call_count, 2)
        self.assertIn('"reason":"control_error"', output.getvalue())

    def test_control_error_requires_observer_to_stop(self):
        with patch('observer.consume_stop', side_effect=[False, True, OSError('failed'), ValueError('bad')]):
            self.assertEqual(control_state(1, 'token'), 'waiting')
            self.assertEqual(control_state(1, 'token'), 'requested')
            self.assertEqual(control_state(1, 'token'), 'error')
            self.assertEqual(control_state(1, 'token'), 'error')

    def test_passive_is_default_and_active_probes_require_explicit_flag(self):
        parser = argument_parser()
        self.assertTrue(parser.parse_args([]).passive_only)
        self.assertTrue(parser.parse_args(['--passive-only']).passive_only)
        self.assertFalse(parser.parse_args(['--active-probes']).passive_only)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(['--passive-only', '--active-probes'])

    def test_packet_rate_guard_stops_on_burst_and_resets_after_window(self):
        guard = PacketRateGuard(3, 10.0)
        self.assertFalse(guard.record(10.0))
        self.assertFalse(guard.record(10.1))
        self.assertFalse(guard.record(10.2))
        self.assertTrue(guard.record(10.3))
        self.assertFalse(guard.record(11.0))
        self.assertFalse(guard.record(9.0))

    def test_passive_mode_never_queues_or_starts_active_probes(self):
        seen = {}
        with patch('observer.events') as events, patch('observer.log_event') as log, \
             patch('observer.threading.Thread') as thread:
            start_worker(True)
            dispatch_observation('example.com', 123, seen, True)
            thread.assert_not_called()
            events.put_nowait.assert_not_called()
            log.assert_called_once_with('seen', 'example.com')
            self.assertEqual(seen['example.com'], 123)

    def test_active_mode_starts_worker_and_queues_observation(self):
        seen = {}
        with patch('observer.events') as events, patch('observer.log_event') as log, \
             patch('observer.threading.Thread') as thread:
            start_worker(False)
            dispatch_observation('example.com', 123, seen, False)
            thread.return_value.start.assert_called_once_with()
            events.put_nowait.assert_called_once_with('example.com')
            self.assertEqual(log.call_count, 2)

    def test_limit_reached_while_logging_does_not_queue_active_probe(self):
        event = threading.Event()
        def reached_limit(*_args):
            event.set()
        with patch('observer.stop', event), patch('observer.events') as events, \
             patch('observer.log_event', side_effect=reached_limit):
            dispatch_observation('example.com', 123, {}, False)
            events.put_nowait.assert_not_called()

    def test_worker_does_not_start_queued_probe_after_stop(self):
        from observer import worker
        event = threading.Event()
        def stop_while_waiting(**_kwargs):
            event.set()
            return 'example.com'
        with patch('observer.stop', event), patch('observer.events') as events, \
             patch('observer.diagnose') as diagnose:
            events.get.side_effect = stop_while_waiting
            worker()
            diagnose.assert_not_called()
            events.task_done.assert_called_once_with()

    def test_ru_is_never_queued_even_if_active_mode_is_enabled(self):
        seen = {}
        with patch('observer.events') as events, patch('observer.log_event') as log:
            dispatch_observation('example.ru', 123, seen, False)
            events.put_nowait.assert_not_called()
            log.assert_called_once_with('seen', 'example.ru')
            self.assertEqual(seen['example.ru'], 123)

    def test_onion_is_observed_but_never_queued_for_dns_probe(self):
        seen = {}
        with patch('observer.events') as events, patch('observer.log_event'):
            dispatch_observation('hidden.onion', 123, seen, False)
            events.put_nowait.assert_not_called()
            self.assertEqual(seen['hidden.onion'], 123)
    def test_capacity_pruning_is_rate_limited(self):
        cache = {str(i): 10 for i in range(4096)}
        compacted, next_prune = compact_seen(cache, 20, 0, 60)
        self.assertEqual(len(compacted), 4096)
        self.assertEqual(next_prune, 50)
        same, deadline = compact_seen(compacted, 49, next_prune, 1)
        self.assertIs(same, compacted)
        self.assertEqual(deadline, 50)
        cleared, _ = compact_seen(compacted, 50, deadline, 1)
        self.assertEqual(cleared, {})
    def test_drop_ids_must_be_non_root_integers(self):
        validate_drop_ids(1234, 2345)
        for uid, gid in ((0, 1), (1, 0), (-1, 2), (1, True), (2147483648, 1)):
            with self.subTest(uid=uid, gid=gid), self.assertRaises(ValueError):
                validate_drop_ids(uid, gid)

    def test_invalid_drop_ids_fail_before_opening_raw_socket(self):
        with patch("observer.socket.socket") as socket_factory, redirect_stderr(StringIO()):
            for args in (["--uid", "0", "--gid", "1"], ["--uid", "1234"]):
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    main(args)
            socket_factory.assert_not_called()

    def test_invalid_run_limits_fail_before_opening_raw_socket(self):
        for args in (['--duration-seconds', '29'], ['--duration-seconds', '14401'],
                     ['--max-records', '49'], ['--max-records', '5001'],
                     ['--max-packets-per-second', '99'], ['--max-packets-per-second', '50001']):
            with self.subTest(args=args), patch('observer.socket.socket') as factory, redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit):
                    main(args)
                factory.assert_not_called()

    def test_saved_root_id_and_supplementary_groups_are_rejected(self):
        with patch("observer.os.getresuid", return_value=(123, 123, 0), create=True), \
             patch("observer.os.getresgid", return_value=(456, 456, 456), create=True), \
             patch("observer.os.getgroups", return_value=[], create=True):
            with self.assertRaises(RuntimeError):
                verify_drop_ids(123, 456)
        with patch("observer.os.getresuid", return_value=(123, 123, 123), create=True), \
             patch("observer.os.getresgid", return_value=(456, 456, 456), create=True), \
             patch("observer.os.getgroups", return_value=[0], create=True):
            with self.assertRaises(RuntimeError):
                verify_drop_ids(123, 456)

    def test_probe_dependencies_are_loaded_before_privilege_drop(self):
        code = ("import observer,sys; "
                "assert 'core.testers.isp_detector' in sys.modules; "
                "assert 'core.testers.tls_tester' in sys.modules")
        subprocess.run([sys.executable, "-c", code], check=True, capture_output=True)

    def test_regular_query(self):
        self.assertEqual(name_from_query(packet()), "example.com")
        self.assertTrue(maybe_udp_dns(packet()))
        response = bytearray(packet())
        response[34:38] = b'\x00\x35\x9c\x40'
        self.assertTrue(maybe_udp_dns(response))

    def test_prefilter_rejects_non_dns_without_crashing_on_truncation(self):
        data = bytearray(packet())
        data[36:38] = b'\x00\x50'  # UDP destination port 80.
        self.assertFalse(maybe_udp_dns(data))
        for size in range(42):
            self.assertFalse(maybe_udp_dns(packet()[:size]))
        data = bytearray(packet())
        data[23] = 6
        self.assertFalse(maybe_udp_dns(data))

    def test_prefilter_keeps_valid_dns_with_ipv4_options(self):
        data = bytearray(packet())
        data[14] = 0x46
        data[16:18] = struct.pack('!H', struct.unpack('!H', data[16:18])[0] + 4)
        data[34:34] = b'\x01\x01\x01\x01'
        self.assertTrue(maybe_udp_dns(data))
        self.assertEqual(name_from_query(data), 'example.com')

    def test_internal_name_skipped(self):
        self.assertIsNone(name_from_query(packet("router.local")))

    def test_invalid_labels_and_non_query_opcodes_are_ignored(self):
        for name in ('-bad.example', 'bad-.example', 'bad_name.example'):
            with self.subTest(name=name):
                self.assertIsNone(name_from_query(packet(name)))
        altered = bytearray(packet())
        altered[44] |= 0x08  # DNS opcode, not a standard query.
        self.assertIsNone(name_from_query(altered))

    def test_truncated_or_invalid_packet_skipped(self):
        self.assertIsNone(name_from_query(packet()[:-2]))
        bad = bytearray(packet())
        bad[14] = 0x40
        self.assertIsNone(name_from_query(bad))

    def test_fragment_skipped(self):
        bad = bytearray(packet())
        bad[20] = 0x20
        self.assertIsNone(name_from_query(bad))

    def test_udp_data_beyond_ip_datagram_skipped(self):
        bad = bytearray(packet())
        bad[16:18] = struct.pack("!H", 40)
        self.assertIsNone(name_from_query(bad))


if __name__ == "__main__":
    unittest.main()
