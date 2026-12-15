import json
import os
import subprocess
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

import compare_selected
import review_queue


class SelectedComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.queue = {"candidates": [{"domain": "one.example", "decision": "manual_review_only"},
                                     {"domain": "two.example", "decision": "manual_review_only"}]}

    def tearDown(self):
        self.temp.cleanup()

    @patch.object(compare_selected.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("compare_selected.socket.if_nametoindex", return_value=1)
    @patch("compare_selected.measure")
    def test_selected_results_are_private_files_and_attachable(self, measure, _index):
        measure.side_effect = lambda name, *_: {"domain": name, "observations": [], "automatic_route_change": False}
        count = compare_selected.run_selected(self.queue, ["one.example", "two.example"], "wan", "vpn", self.root)
        self.assertEqual(count, 2)
        paths = list(self.root.glob("*.json"))
        self.assertEqual(len(paths), 2)
        self.assertTrue(all("one.example" not in p.name and "two.example" not in p.name for p in paths))
        for path in paths:
            data = json.loads(path.read_text(encoding="utf-8"))
            review_queue.attach_comparison(self.queue, data)
        self.assertTrue(all("comparison" in candidate for candidate in self.queue["candidates"]))

    @patch("compare_selected.measure")
    def test_ru_or_unselected_names_never_trigger_network(self, measure):
        self.queue["candidates"].append({"domain": "service.ru", "decision": "manual_review_only"})
        for domain in ("service.ru", "other.example"):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                compare_selected.run_selected(self.queue, [domain], "wan", "vpn", self.root)
        measure.assert_not_called()

    @patch("compare_selected.measure")
    def test_existing_file_stops_before_network(self, measure):
        target = compare_selected.selected_targets(self.queue, ["one.example"], self.root)[0][1]
        target.write_text("keep", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            compare_selected.run_selected(self.queue, ["one.example"], "wan", "vpn", self.root)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")
        measure.assert_not_called()

    @patch.object(compare_selected.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("compare_selected.measure")
    def test_bad_interface_and_too_many_domains_stop_before_network(self, measure):
        with self.assertRaises(ValueError):
            compare_selected.run_selected(self.queue, ["one.example"], "../bad", "vpn", self.root)
        with self.assertRaises(ValueError):
            compare_selected.run_selected(self.queue, ["one.example"] * 4, "wan", "vpn", self.root)
        self.assertEqual(list(self.root.iterdir()), [])
        measure.assert_not_called()

    @patch.object(compare_selected.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("compare_selected.socket.if_nametoindex", return_value=1)
    @patch("compare_selected.measure")
    def test_explicit_address_for_one_selected_domain(self, measure, _index):
        measure.return_value = {'domain': 'one.example', 'observations': [], 'automatic_route_change': False,
                                'target_address': '9.9.9.9'}
        compare_selected.run_selected(self.queue, ['one.example'], 'wan', 'vpn', self.root, target_address='9.9.9.9')
        measure.assert_called_once_with('one.example', 'wan', 'vpn', target_address='9.9.9.9')
        self.assertEqual(json.loads(next(self.root.glob('*.json')).read_text())['target_address'], '9.9.9.9')

    @patch("compare_selected.measure")
    def test_explicit_address_rejects_multiple_targets_and_private_ips_before_network(self, measure):
        for names, address in ((['one.example', 'two.example'], '9.9.9.9'),
                               (['one.example'], '192.168.1.1'),
                               (['one.example'], '224.0.0.1')):
            with self.subTest(names=names, address=address), self.assertRaises(ValueError):
                compare_selected.run_selected(self.queue, names, 'wan', 'vpn', self.root, target_address=address)
        measure.assert_not_called()

    @patch.object(compare_selected.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("compare_selected.socket.if_nametoindex", return_value=1)
    @patch('interface_compare.subprocess.Popen')
    def test_manual_comparison_timeout_keeps_no_child_details(self, popen, _index):
        child = popen.return_value
        child.communicate.side_effect = [subprocess.TimeoutExpired('private command', 45), (b'', b'private')]
        compare_selected.run_selected(self.queue, ['one.example'], 'wan', 'vpn', self.root,
                                      target_address='9.9.9.9')
        self.assertEqual(popen.call_args.args[0][-2:], ['--address', '9.9.9.9'])
        self.assertEqual(child.communicate.call_args_list[0].kwargs['timeout'], 45)
        child.kill.assert_called_once()
        self.assertEqual(child.communicate.call_count, 2)
        data = json.loads(next(self.root.glob('*.json')).read_text(encoding='utf-8'))
        self.assertEqual(data['error'], 'TimeoutExpired')
        from static_report import comparison_text
        self.assertIn('Истекло время всей проверки', comparison_text(data))
        self.assertNotIn('private', str(data))
        self.assertEqual(data['review_hint'], 'insufficient_evidence')

    @patch.object(compare_selected.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("compare_selected.socket.if_nametoindex", return_value=1)
    @patch("compare_selected.measure", side_effect=OSError("sensitive exception detail"))
    def test_dns_or_transport_failure_is_inconclusive_and_does_not_log_details(self, _measure, _index):
        compare_selected.run_selected(self.queue, ["one.example"], "wan", "vpn", self.root)
        data = json.loads(next(self.root.glob("*.json")).read_text(encoding="utf-8"))
        self.assertEqual(data["review_hint"], "insufficient_evidence")
        self.assertFalse(data["automatic_route_change"])
        self.assertNotIn("sensitive exception detail", str(data))

    @patch.object(compare_selected.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("compare_selected.socket.if_nametoindex", return_value=1)
    @patch("compare_selected.measure", side_effect=OSError("sensitive exception detail"))
    def test_explicit_address_failure_preserves_attempt_provenance(self, _measure, _index):
        compare_selected.run_selected(self.queue, ["one.example"], "wan", "vpn", self.root,
                                     target_address="9.9.9.9")
        data = json.loads(next(self.root.glob("*.json")).read_text(encoding="utf-8"))
        self.assertEqual(data["dns_route"], "target_address_explicit")
        self.assertEqual(data["target_address"], "9.9.9.9")
        self.assertEqual(data["review_hint"], "insufficient_evidence")

    @unittest.skipUnless(os.name == "posix", "POSIX directory modes")
    def test_public_directory_is_rejected(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            compare_selected.selected_targets(self.queue, ["one.example"], self.root)

    @unittest.skipUnless(os.name == "posix", "symlink creation may require elevated privileges on Windows")
    def test_symlink_directory_is_rejected(self):
        target = self.root / "target"
        target.mkdir(mode=0o700)
        link = self.root / "link"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(ValueError):
            compare_selected.selected_targets(self.queue, ["one.example"], link)

    @unittest.skipUnless(os.name == "posix", "POSIX directory descriptor")
    @patch.object(compare_selected.socket, "SO_BINDTODEVICE", 25, create=True)
    @patch("compare_selected.socket.if_nametoindex", return_value=1)
    @patch("compare_selected.measure")
    def test_replaced_directory_during_measurement_does_not_redirect_output(self, measure, _index):
        original = self.root / 'results'
        moved = self.root / 'original'
        replacement = self.root / 'replacement'
        original.mkdir(mode=0o700)
        replacement.mkdir(mode=0o700)
        def swap(name, *_):
            original.rename(moved)
            original.symlink_to(replacement, target_is_directory=True)
            return {'domain': name, 'observations': [], 'automatic_route_change': False}
        measure.side_effect = swap
        compare_selected.run_selected(self.queue, ['one.example'], 'wan', 'vpn', original)
        self.assertEqual(len(list(moved.glob('*.json'))), 1)
        self.assertEqual(list(replacement.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "POSIX FIFO test")
    @patch("compare_selected.run_selected")
    def test_fifo_queue_fails_before_network(self, run_selected):
        fifo = self.root / "queue"
        os.mkfifo(fifo)
        with patch.object(sys, 'argv', ['compare_selected.py', str(fifo), 'wan', 'vpn',
                                       'one.example', '--out-dir', str(self.root)]):
            with self.assertRaises(SystemExit):
                compare_selected.main()
        run_selected.assert_not_called()


if __name__ == "__main__":
    unittest.main()
