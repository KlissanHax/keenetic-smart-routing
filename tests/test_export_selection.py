import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from export_selection import make_selection


class ExportSelectionTests(unittest.TestCase):
    def test_ru_export_rejected_even_from_old_queue(self):
        queue = {"candidates": [{"domain": "example.ru", "decision": "manual_review_only"}]}
        for name in ("example.ru", "EXAMPLE.RU", "example.ru."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                make_selection(queue, [name])

    def setUp(self):
        self.queue = {"candidates": [{"domain": "www.example.com", "decision": "manual_review_only"}]}

    def test_demo_cannot_be_used_as_real_proposal(self):
        self.queue['demo'] = True
        with self.assertRaises(ValueError):
            make_selection(self.queue, ['www.example.com'])

    def test_only_selected_exact_domain_is_exported(self):
        self.assertEqual(make_selection(self.queue, ["www.example.com", "www.example.com"]), ["www.example.com"])
        with self.assertRaises(ValueError):
            make_selection(self.queue, ["example.com"])

    def test_invalid_or_internal_names_rejected(self):
        for value in ("192.168.1.1", "router.local", "*.example.com", "example.com..", "a/../b.com", "hidden.ONION."):
            with self.subTest(value=value), self.assertRaises(ValueError):
                make_selection({"candidates": [{"domain": value, "decision": "manual_review_only"}]}, [value])

    def test_refuses_more_than_300(self):
        with self.assertRaises(ValueError):
            make_selection(self.queue, ["www.example.com"] * 301)

    def test_cli_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            q = base / "queue.json"
            output = base / "out.txt"
            q.write_text(json.dumps(self.queue), encoding="utf-8")
            output.write_text("do not overwrite", encoding="utf-8")
            result = subprocess.run([sys.executable, "export_selection.py", str(q), "www.example.com", "--out", str(output)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_text(encoding="utf-8"), "do not overwrite")

    def test_cli_rejects_oversized_queue_without_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            q = base / "queue.json"
            output = base / "out.txt"
            q.write_bytes(b" " * (5 * 1024 * 1024 + 1))
            result = subprocess.run([sys.executable, "export_selection.py", str(q), "www.example.com", "--out", str(output)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_cli_exports_valid_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            q = base / "queue.json"
            output = base / "out.txt"
            q.write_text(json.dumps(self.queue), encoding="utf-8")
            result = subprocess.run([sys.executable, "export_selection.py", str(q), "www.example.com", "--out", str(output)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            self.assertEqual(output.read_text(encoding="utf-8"), "www.example.com\n")


if __name__ == "__main__":
    unittest.main()
