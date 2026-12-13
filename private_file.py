"""Create a new output file with restrictive POSIX permissions."""
import os


def write_private_new(path, content, *, dir_fd=None, sync=False):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0)
    if dir_fd is not None and (not isinstance(path, str) or os.path.basename(path) != path or path in ('.', '..')):
        raise ValueError('expected a filename inside the open directory')
    fd = os.open(path, flags, 0o600, dir_fd=dir_fd) if dir_fd is not None else os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as target:
        target.write(content)
        if sync:
            target.flush()
            os.fsync(target.fileno())
