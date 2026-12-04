from pathlib import Path
import datetime
import json
import tempfile
import unittest

from process_hint import inspect_observer, latest_lifecycle, lifecycle_freshness
from process_identity import read_identity


class ProcessHintTests(unittest.TestCase):
    def test_matching_name_is_only_a_hint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process = root / "123"
            process.mkdir()
            (process / "cmdline").write_bytes(b"python3\0/opt/app/observer.py\0")
            (process / "stat").write_bytes(b"123 (python3) S 1 2 3")
            result = inspect_observer(123, root)
            self.assertIn("Найден процесс", result)
            self.assertIn("не подтверждена", result)
            (process / "stat").write_bytes(b"123 (python3) Z 1 2 3")
            self.assertIn("завершившийся", inspect_observer(123, root))

    def test_unrelated_or_inaccessible_process_not_called_observer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process = root / "123"
            process.mkdir()
            (process / "cmdline").write_bytes(b"python3\0observer.py.bak\0")
            (process / "stat").write_bytes(b"123 (python3) S 1")
            self.assertIn("не соответствует", inspect_observer(123, root))
            self.assertIn("недоступны", inspect_observer(124, root))

    def test_invalid_pid_cannot_escape_proc_directory(self):
        for value in (-1, 0, "../1", True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inspect_observer(value)

    def test_identity_checks_start_ticks_and_boot_id(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            process = root / "123"
            process.mkdir()
            (process / "cmdline").write_bytes(b"python3\0/opt/app/observer.py\0")
            (process / "stat").write_bytes(b"123 (python3) S " + b"0 " * 18 + b"987")
            boot = root / "sys/kernel/random/boot_id"
            boot.parent.mkdir(parents=True)
            boot.write_text("11111111-1111-1111-1111-111111111111\n", encoding="ascii")
            identity = read_identity(123, root)
            self.assertEqual(identity["start_ticks"], 987)
            self.assertIn("совпадает", inspect_observer(123, root, identity))
            identity["start_ticks"] = 988
            self.assertIn("другому запуску", inspect_observer(123, root, identity))

    def test_last_valid_lifecycle_and_malformed_entries(self):
        lines = ["2026-11-30 12:00:00 started - {\"pid\":123,\"identity\":null}",
                 "2026-11-30 12:01:00 heartbeat - {\"pid\":123,\"identity\":null}",
                 "2026-11-30 12:02:00 heartbeat - {\"pid\":true}"]
        result = latest_lifecycle(lines)
        self.assertEqual(result["stage"], "heartbeat")
        self.assertEqual(result["timestamp"], "2026-11-30 12:01:00")

    def test_capacity_counters_are_optional_and_validated(self):
        prefix = '2026-11-30 12:01:00 heartbeat - '
        valid = prefix + '{"pid":123,"identity":null,"skipped_capacity":{"queries":3,"dns_replies":1}}'
        self.assertEqual(latest_lifecycle([valid])['skipped_capacity'], {'queries': 3, 'dns_replies': 1})
        invalid = valid.replace('"queries":3', '"queries":-1')
        self.assertIsNone(latest_lifecycle([invalid])['skipped_capacity'])
        self.assertIsNone(latest_lifecycle([prefix + '{"pid":123}'])['skipped_capacity'])
        passive = prefix + '{"pid":123,"mode":"passive"}'
        self.assertEqual(latest_lifecycle([passive])['mode'], 'passive')

    def test_freshness_never_claims_success_and_handles_clock_skew(self):
        entry = {"timestamp": "2026-11-30 12:00:00"}
        recent = lifecycle_freshness(entry, datetime.datetime(2026, 11, 30, 12, 1))
        self.assertIn("не подтверждена", recent)
        stale = lifecycle_freshness(entry, datetime.datetime(2026, 11, 30, 12, 5))
        self.assertIn("старше трёх минут", stale)
        future = lifecycle_freshness(entry, datetime.datetime(2026, 11, 30, 11, 55))
        self.assertIn("впереди локальных часов", future)

    def test_traffic_counters_are_optional_bounded_and_consistent(self):
        prefix = '2026-11-30 12:01:00 heartbeat - '
        valid = {'pid': 123, 'traffic_counts': {'packets': 20, 'dns_queries': 5,
                                               'dns_errors': 3, 'matched_dns_errors': 1}}
        self.assertEqual(latest_lifecycle([prefix + json.dumps(valid)])['traffic_counts'], valid['traffic_counts'])
        valid['traffic_counts']['matched_dns_errors'] = 4
        self.assertIsNone(latest_lifecycle([prefix + json.dumps(valid)])['traffic_counts'])
        valid['traffic_counts']['matched_dns_errors'] = True
        self.assertIsNone(latest_lifecycle([prefix + json.dumps(valid)])['traffic_counts'])
        self.assertIsNone(latest_lifecycle([prefix + '{"pid":123}'])['traffic_counts'])

    def test_rate_limit_stop_reason_is_preserved(self):
        line = '2026-11-30 12:01:00 stopped - {"pid":123,"reason":"packet_rate_limit"}'
        self.assertEqual(latest_lifecycle([line])['reason'], 'packet_rate_limit')
        line = '2026-11-30 12:01:00 stopped - {"pid":123,"reason":"log_byte_limit"}'
        self.assertEqual(latest_lifecycle([line])['reason'], 'log_byte_limit')
        line = '2026-11-30 12:01:00 stopped - {"pid":123,"reason":"log_write_error"}'
        self.assertEqual(latest_lifecycle([line])['reason'], 'log_write_error')
        line = '2026-11-30 12:01:00 stopped - {"pid":123,"reason":"control_error"}'
        self.assertEqual(latest_lifecycle([line])['reason'], 'control_error')
        line = '2026-11-30 12:01:00 stopped - {"pid":123,"reason":"capture_error"}'
        self.assertEqual(latest_lifecycle([line])['reason'], 'capture_error')


if __name__ == "__main__":
    unittest.main()
