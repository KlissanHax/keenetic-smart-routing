import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import static_report


class StaticReportTests(unittest.TestCase):
    def test_untrusted_values_are_escaped_without_external_content(self):
        queue = {"candidates": [{"domain": '<script>alert(1)</script>',
                                "all_results": {"tcp_error": 2}, "last_observed": "now"}]}
        page = static_report.render(queue)
        self.assertNotIn('<script>alert(1)</script>', page)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', page)
        self.assertIn("default-src 'none'", page)
        self.assertNotIn('<script', page)
        self.assertIn('Ошибка соединения TCP: 2', page)

    def test_empty_queue_and_invalid_input(self):
        self.assertIn("Нет случаев для просмотра", static_report.render({"candidates": []}))
        with self.assertRaises(ValueError):
            static_report.render({"candidates": "invalid"})

    def test_cli_does_not_overwrite_report(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            queue = base / "queue.json"
            output = base / "report.html"
            queue.write_text(json.dumps({"candidates": []}), encoding="utf-8")
            output.write_text("keep", encoding="utf-8")
            result = subprocess.run([sys.executable, "static_report.py", str(queue), "--out", str(output)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
