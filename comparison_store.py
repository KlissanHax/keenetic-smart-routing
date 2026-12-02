"""Read bounded local comparison files; never issue network or router commands."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

MAX_FILES = 100
MAX_ENTRIES = 1000
MAX_FILE_BYTES = 128 * 1024
MAX_TOTAL_BYTES = 5 * 1024 * 1024
FILE_NAME = re.compile(r"comparison-[0-9a-f]{16}\.json")


def load_directory(path):
    root = Path(path)
    dir_fd = None
    if os.name == 'posix':
        if (os.open not in os.supports_dir_fd or os.scandir not in os.supports_fd
                or not hasattr(os, 'O_DIRECTORY') or not hasattr(os, 'O_NOFOLLOW')):
            raise ValueError('secure directory access is unavailable')
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    else:
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or root.is_symlink():
            raise ValueError('comparison directory must not be a symlink')
    try:
        if dir_fd is not None:
            info = os.fstat(dir_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError('comparison directory must be owned and private')
        return _load_open_directory(root, dir_fd)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def _load_open_directory(root, dir_fd):
    names = []
    with os.scandir(dir_fd if dir_fd is not None else root) as entries:
        for index, entry in enumerate(entries):
            if index >= MAX_ENTRIES:
                raise ValueError("too many directory entries")
            if FILE_NAME.fullmatch(entry.name):
                if entry.is_symlink():
                    raise ValueError("comparison files cannot be symlinks")
                names.append(entry.name)
                if len(names) > MAX_FILES:
                    raise ValueError("too many comparison files")
    result = []
    total = 0
    for name in sorted(names):
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(name, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(root / name, flags)
        with os.fdopen(fd, "rb") as source:
            meta = os.fstat(source.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_FILE_BYTES:
                raise ValueError("invalid comparison file")
            if os.name == "posix" and (meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) & 0o077):
                raise ValueError("comparison file must be owned and private")
            data = source.read(MAX_FILE_BYTES + 1)
        total += len(data)
        if len(data) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
            raise ValueError("comparison files exceed size limit")
        item = json.loads(data.decode("utf-8-sig"))
        if not isinstance(item, dict) or not isinstance(item.get("domain"), str):
            raise ValueError("invalid comparison contents")
        domain = item["domain"]
        if not re.fullmatch(r"[a-z0-9.-]{1,253}", domain):
            raise ValueError("invalid comparison domain")
        expected = "comparison-" + hashlib.sha256(domain.encode("ascii")).hexdigest()[:16] + ".json"
        if expected != name or item.get("automatic_route_change") is not False or not isinstance(item.get("observations"), list):
            raise ValueError("comparison metadata mismatch")
        result.append(item)
    return result
