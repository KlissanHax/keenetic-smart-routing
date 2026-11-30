from pathlib import Path
import tempfile
import unittest

from process_hint import inspect_observer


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


if __name__ == "__main__":
    unittest.main()
