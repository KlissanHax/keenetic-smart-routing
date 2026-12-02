"""Compare a source bundle with the local source tree; no network or installation."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import zipfile

from build_bundle import BUNDLE_FILES, MAX_TOTAL_BYTES, read_sources
from inventory_diff import open_regular_file

MAX_ARCHIVE_BYTES = 16 * 1024 * 1024


def verify(bundle_path, source_dir):
    local = dict(read_sources(source_dir))
    with open_regular_file(bundle_path) as source:
        if source.seek(0, 2) > MAX_ARCHIVE_BYTES:
            raise ValueError('archive exceeds size limit')
        source.seek(0)
        with zipfile.ZipFile(source) as bundle:
            entries = bundle.infolist()
            names = [entry.filename for entry in entries]
            if len(names) != len(BUNDLE_FILES) or len(set(names)) != len(names) or set(names) != set(BUNDLE_FILES):
                raise ValueError('archive has missing, duplicate, or unexpected entries')
            total = 0
            changed = []
            for entry in entries:
                mode = entry.external_attr >> 16
                if entry.is_dir() or stat.S_ISLNK(mode) or entry.flag_bits & 1:
                    raise ValueError('unsupported archive entry')
                total += entry.file_size
                if total > MAX_TOTAL_BYTES or entry.file_size > MAX_TOTAL_BYTES:
                    raise ValueError('archive contents exceed size limit')
                with bundle.open(entry) as item:
                    contents = item.read(MAX_TOTAL_BYTES + 1)
                if len(contents) != entry.file_size:
                    raise ValueError('invalid archive entry length')
                if hashlib.sha256(contents).digest() != hashlib.sha256(local[entry.filename]).digest():
                    changed.append(entry.filename)
    return {'matches_local_sources': not changed, 'different_files': sorted(changed),
            'file_count': len(entries), 'network_changes': False,
            'note': ('Comparison with the current local tree only. This does not authenticate the '
                     'publisher or prove the sources are safe. No files were extracted or installed.')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('--source-dir', type=Path, default=Path(__file__).parent)
    args = parser.parse_args()
    try:
        result = verify(args.bundle, args.source_dir)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result['matches_local_sources'] else 1
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        parser.exit(1, 'Bundle verification failed: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
