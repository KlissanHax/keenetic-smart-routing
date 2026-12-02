import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import comparison_store

from comparison_store import load_directory
from private_file import write_private_new
from review_queue import attach_available


def store(root, domain, item=None):
    name = "comparison-" + hashlib.sha256(domain.encode("ascii")).hexdigest()[:16] + ".json"
    data = item if item is not None else {"domain": domain, "observations": [], "automatic_route_change": False}
    path = root / name
    write_private_new(path, json.dumps(data))
    return path


class ComparisonStoreTests(unittest.TestCase):
    def test_only_matching_local_files_are_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store(root, "example.com")
            (root / "unrelated.txt").write_text("private", encoding="utf-8")
            result = load_directory(root)
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["domain"], "example.com")

    def test_bad_metadata_or_filename_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store(root, "example.com", {"domain": "other.example", "observations": [], "automatic_route_change": False})
            with self.assertRaises(ValueError):
                load_directory(root)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions and symlinks")
    def test_shared_directory_and_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                load_directory(root)
            root.chmod(0o700)
            path = store(root, "example.com")
            real = root / "elsewhere"
            path.rename(real)
            path.symlink_to(real)
            with self.assertRaises((ValueError, OSError)):
                load_directory(root)

    @unittest.skipUnless(os.name == 'posix' and os.scandir in os.supports_fd and os.open in os.supports_dir_fd,
                         'secure POSIX directory descriptors')
    def test_directory_replacement_cannot_redirect_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            root, moved, replacement = parent / 'current', parent / 'old', parent / 'replacement'
            root.mkdir(mode=0o700)
            replacement.mkdir(mode=0o700)
            store(root, 'example.com', {'domain': 'example.com', 'observations': [],
                                        'automatic_route_change': False, 'marker': 'original'})
            store(replacement, 'example.com', {'domain': 'example.com', 'observations': [],
                                               'automatic_route_change': False, 'marker': 'replacement'})
            original_load = comparison_store._load_open_directory
            def swap_then_load(path, directory_fd):
                root.rename(moved)
                replacement.rename(root)
                return original_load(path, directory_fd)
            with patch('comparison_store._load_open_directory', side_effect=swap_then_load):
                result = load_directory(root)
            self.assertEqual(result[0]['marker'], 'original')

    def test_attach_skips_ru_and_unmatched_without_applying_routes(self):
        queue = {"candidates": [{"domain": "example.com", "decision": "manual_review_only"}]}
        comparisons = [{"domain": name, "observations": [], "automatic_route_change": False}
                       for name in ("example.com", "other.example", "service.ru")]
        result = attach_available(queue, comparisons)
        self.assertEqual(result["comparison_import"], {"attached": 1, "unmatched": 1, "excluded": 1})
        self.assertEqual(result["candidates"][0]["decision"], "manual_review_only")

    def test_invalid_batch_does_not_partially_attach(self):
        queue = {"candidates": [{"domain": "example.com", "decision": "manual_review_only"}]}
        item = {"domain": "example.com", "observations": [], "automatic_route_change": False}
        with self.assertRaises(ValueError):
            attach_available(queue, [item, item])
        self.assertNotIn("comparison", queue["candidates"][0])


if __name__ == "__main__":
    unittest.main()
